"""Cloudflare analytics source: who reached the tunnelled services, from where, with what result.

Reads the GraphQL `httpRequestsAdaptiveGroups` dataset with a read-only token. Each request path is classified by
`probes.classify` and then dropped: only the probe category is stored (paths can contain secrets).
"""
from __future__ import annotations

import logging
import time
from datetime import datetime, timezone
from typing import Optional

import requests

from .config import Config
from .entry import Entry, FetchResult, SourceError, iso_from_ms, parse_rfc3339
from .probes import SECRET_CATEGORIES, classify

log = logging.getLogger(__name__)

API = "https://api.cloudflare.com/client/v4"
BUCKET_MS = 300_000          # Cloudflare's five-minute groups
SETTLE_MS = 600_000          # a bucket is read only once it is 10 minutes old, so late data has landed in it
MAX_WINDOW_MS = 3_600_000    # one query covers at most an hour
LIMIT = 10_000               # the most groups Cloudflare returns per query on this plan

QUERY = (
    "query($zone:String!,$from:Time!,$to:Time!,$limit:Int!){viewer{zones(filter:{zoneTag:$zone}){"
    "httpRequestsAdaptiveGroups(limit:$limit,filter:{datetime_geq:$from,datetime_lt:$to}){"
    "count sum{edgeResponseBytes} dimensions{datetimeFiveMinutes clientRequestHTTPHost clientIP "
    "clientCountryName edgeResponseStatus clientRequestPath securitySource "
    "edgeResponseContentTypeName}}}}}"
)


def _text(value) -> Optional[str]:
    value = str(value).strip() if value is not None else ""
    return value or None


def _iso_z(ms: int) -> str:
    return datetime.fromtimestamp(ms / 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class CloudflareSource:
    source = "cloudflare"
    # State position = the exclusive end boundary (epoch ms) up to which buckets were read; records carry the
    # bucket's start time.

    def __init__(self, cfg: Config, session: requests.Session | None = None, now=time.time, timeout: int = 30):
        self.cfg = cfg
        self.instance = cfg.cloudflare_zone
        self.session = session or requests.Session()
        self.now, self.timeout = now, timeout
        self._zone_id: Optional[str] = None

    # --- talking to Cloudflare ---------------------------------------------------------
    def _request(self, method: str, path: str, **kwargs) -> dict:
        try:
            resp = self.session.request(method, API + path, timeout=self.timeout,
                                        headers={"Authorization": f"Bearer {self.cfg.cloudflare_token}"}, **kwargs)
        except requests.RequestException as exc:
            raise SourceError(f"Cloudflare request failed ({type(exc).__name__})") from exc
        if resp.status_code != 200:
            raise SourceError(f"Cloudflare returned HTTP {resp.status_code} for {path}")
        try:
            payload = resp.json()
        except ValueError as exc:
            raise SourceError("Cloudflare reply is not JSON") from exc
        if not isinstance(payload, dict):
            raise SourceError("Cloudflare reply is not the expected shape")
        return payload

    def zone_id(self) -> str:
        if self._zone_id is None:
            payload = self._request("GET", "/zones", params={"name": self.cfg.cloudflare_zone})
            found = payload.get("result")
            if not isinstance(found, list) or not found or not isinstance(found[0], dict) or not found[0].get("id"):
                raise SourceError(f"Cloudflare zone {self.cfg.cloudflare_zone!r} not found for this token")
            self._zone_id = str(found[0]["id"])
        return self._zone_id

    def _groups(self, lo_ms: int, hi_ms: int) -> list:
        payload = self._request("POST", "/graphql", json={
            "query": QUERY,
            "variables": {"zone": self.zone_id(), "from": _iso_z(lo_ms), "to": _iso_z(hi_ms), "limit": LIMIT}})
        if payload.get("errors"):
            first = payload["errors"][0]
            message = first.get("message", "unknown") if isinstance(first, dict) else "unknown"
            raise SourceError(f"Cloudflare GraphQL error: {str(message)[:150]}")
        try:
            rows = payload["data"]["viewer"]["zones"][0]["httpRequestsAdaptiveGroups"]
        except (KeyError, IndexError, TypeError) as exc:
            raise SourceError("Cloudflare reply is not the expected shape") from exc
        if not isinstance(rows, list):
            raise SourceError("Cloudflare reply is not the expected shape")
        return rows

    # --- the poll ----------------------------------------------------------------------
    def fetch(self, position: Optional[int]) -> FetchResult:
        """Read the settled five-minute buckets since `position` (an exclusive end boundary, epoch ms)."""
        result = FetchResult()
        end = (int(self.now() * 1000) - SETTLE_MS) // BUCKET_MS * BUCKET_MS
        start = end - self.cfg.cloudflare_backfill_hours * 3_600_000 if position is None else position
        if end <= start:
            return result
        lo = start
        while lo < end:
            hi = min(lo + MAX_WINDOW_MS, end)
            rows = self._groups(lo, hi)
            if len(rows) >= LIMIT:
                result.drop("window_overflow")
                log.warning("cloudflare: the window %s to %s returned %d groups, the most Cloudflare gives; "
                            "some traffic is not counted", _iso_z(lo), _iso_z(hi), len(rows))
            self._add_rows(rows, result)
            lo = hi
        result.seen_ts(end)
        return result

    # --- turning groups into records ---------------------------------------------------
    def _add_rows(self, rows, result: FetchResult) -> None:
        merged: dict = {}
        for row in rows:
            if not isinstance(row, dict):
                result.drop("bad_entry")
                continue
            dims = row.get("dimensions") or {}
            try:
                ts = parse_rfc3339(dims["datetimeFiveMinutes"])
            except (KeyError, ValueError, TypeError):
                result.drop("no_timestamp")
                continue
            status = dims.get("edgeResponseStatus")
            key = (ts, _text(dims.get("clientRequestHTTPHost")), _text(dims.get("clientIP")),
                   _text(dims.get("clientCountryName")), status if isinstance(status, int) else None,
                   classify(dims.get("clientRequestPath")), _text(dims.get("securitySource")),
                   _text(dims.get("edgeResponseContentTypeName")))
            total = merged.setdefault(key, [0, 0])
            total[0] += int(row.get("count") or 0)
            total[1] += int((row.get("sum") or {}).get("edgeResponseBytes") or 0)
        zone = self.cfg.cloudflare_zone
        for key, (count, size) in merged.items():
            ts, host, ip, country, status, probe, security, content_type = key
            service = None
            if host:
                if host.endswith("." + zone):
                    service = host[: -len(zone) - 1]
                else:
                    service = "(root)" if host == zone else host
            firewall = security not in (None, "unknown")
            record = {
                "_time": iso_from_ms(ts),
                "source": self.source,
                "instance": self.instance,
                "host": host,
                "service": service,
                "client_ip": ip,
                "country": country,
                "status": status,
                "status_class": f"{status // 100}xx" if status is not None else None,
                "blocked": "yes" if status == 403 or firewall else "no",
                "security": security if firewall else None,
                "probe": probe,
                "secret": "yes" if probe in SECRET_CATEGORIES else None,
                "content_type": content_type,
                "requests": count,
                "bytes": size,
            }
            msg = (f"{country or '??'} {ip or 'unknown'} → {service or 'unknown'} "
                   f"{status if status is not None else '??'} ×{count}")
            record["_msg"] = msg + (f" probe={probe}" if probe else "")
            record = {k: v for k, v in record.items() if v is not None}
            entry_id = "|".join("" if part is None else str(part) for part in key)
            result.entries.append(Entry(entry_id, ts, record))
