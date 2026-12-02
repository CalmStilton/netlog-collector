"""UniFi Network system-log source (UniFi's internal v2 API; checked on Network 11)."""
from __future__ import annotations

import hashlib
import json
import logging
import re
import time
from typing import Callable, Dict, Optional, Set

import requests

from .config import Config
from .entry import Entry, FetchResult, SourceError, iso_from_ms

log = logging.getLogger(__name__)

PAGE_SIZE = 200
MAX_PAGES = 200
OVERLAP_MS = 300_000
# Parameters shown after the title in the one-line message, in this order.
SUMMARY = ("p_client", "p_src_client", "p_dst_ip", "p_trigger", "p_interface", "p_network")


_PLACEHOLDER = re.compile(r"\{([A-Z][A-Z0-9_]*)\}")


def render_message(template, params) -> str:
    """Fill UniFi's sentence template, e.g. '{ADMIN} accessed {PLATFORM}', from the event parameters.

    Placeholders with no matching parameter are left as they are.
    """
    if not template:
        return ""
    if not isinstance(params, dict):
        return str(template)

    def fill(match):
        value = params.get(match.group(1))
        if isinstance(value, dict):
            for key in ("name", "display_property_value", "id"):
                if value.get(key) not in (None, ""):
                    return str(value[key])
        elif value is not None:
            return str(value)
        return match.group(0)

    return _PLACEHOLDER.sub(fill, str(template))


def flatten_params(params, drop: Set[str]) -> Dict[str, object]:
    """Turn UniFi's {NAME: {id, name, ip, hostname, ...}} parameters into flat p_* fields."""
    out: Dict[str, object] = {}
    if not isinstance(params, dict):
        return out
    for raw_name, value in params.items():
        name = str(raw_name).lower()
        if name in drop:
            continue
        if isinstance(value, dict):
            if value.get("name") not in (None, ""):
                out[f"p_{name}"] = value["name"]
            if value.get("ip") not in (None, ""):
                out[f"p_{name}_ip"] = value["ip"]
            if value.get("hostname") not in (None, ""):
                out[f"p_{name}_host"] = value["hostname"]
        elif isinstance(value, (list, tuple)):
            out[f"p_{name}"] = json.dumps(value, separators=(",", ":"))
        elif value is not None:
            out[f"p_{name}"] = value
    return out


class UnifiSource:
    source = "unifi"
    instance = "unifi"

    def __init__(self, cfg: Config, session: Optional[requests.Session] = None,
                 now: Callable[[], float] = time.time, timeout: int = 30):
        self.cfg = cfg
        self.base = cfg.unifi_url
        self.session = session or requests.Session()
        self.session.verify = cfg.unifi_verify_tls
        if not cfg.unifi_verify_tls:
            try:
                import urllib3
                urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
            except Exception:  # pragma: no cover
                pass
        self.now = now
        self.timeout = timeout
        self.redact = cfg.redact_map()
        self._csrf: Optional[str] = None

    # --- session -----------------------------------------------------------------------
    def _login(self) -> None:
        try:
            resp = self.session.post(
                f"{self.base}/api/auth/login",
                json={"username": self.cfg.unifi_user, "password": self.cfg.unifi_pass, "remember": False},
                timeout=self.timeout,
            )
        except requests.RequestException as exc:
            raise SourceError(f"UniFi login failed ({type(exc).__name__})") from exc
        if resp.status_code != 200:
            raise SourceError(f"UniFi login failed: HTTP {resp.status_code}")
        self._csrf = resp.headers.get("X-CSRF-Token") or resp.headers.get("X-Updated-CSRF-Token")
        if not self._csrf:
            log.warning("UniFi login gave no CSRF token; requests may be refused")

    def _post(self, path: str, body: dict) -> dict:
        for attempt in (1, 2):
            if self._csrf is None and not self.session.cookies:
                self._login()
            headers = {"X-CSRF-Token": self._csrf} if self._csrf else {}
            try:
                resp = self.session.post(f"{self.base}{path}", json=body, headers=headers,
                                         timeout=self.timeout)
            except requests.RequestException as exc:
                raise SourceError(f"UniFi request failed ({type(exc).__name__})") from exc
            updated = resp.headers.get("X-Updated-CSRF-Token")
            if updated:
                self._csrf = updated
            if resp.status_code in (401, 403) and attempt == 1:
                self.session.cookies.clear()
                self._csrf = None
                self._login()
                continue
            if resp.status_code != 200:
                raise SourceError(f"UniFi returned HTTP {resp.status_code} for {path}")
            try:
                payload = resp.json()
            except ValueError as exc:
                raise SourceError("UniFi reply is not JSON") from exc
            if not isinstance(payload, dict) or not isinstance(payload.get("data"), list):
                raise SourceError("UniFi reply is not the expected shape (data list missing)")
            return payload
        raise SourceError("UniFi request failed after re-login")  # pragma: no cover

    # --- fetching ----------------------------------------------------------------------
    def fetch(self, position: Optional[int]) -> FetchResult:
        result = FetchResult()
        end_ms = int(self.now() * 1000)
        if position is None:
            start_ms = end_ms - self.cfg.unifi_backfill_hours * 3600 * 1000
        else:
            start_ms = max(0, position - OVERLAP_MS)
        for feed in self.cfg.unifi_logs:
            path = f"/proxy/network/v2/api/site/{self.cfg.unifi_site}/system-log/{feed}"
            page = 0
            while page < MAX_PAGES:
                payload = self._post(path, {"timestampFrom": start_ms, "timestampTo": end_ms,
                                            "pageNumber": page, "pageSize": PAGE_SIZE})
                for ev in payload["data"]:
                    self._add(feed, ev, result)
                total = payload.get("total_page_count")
                page += 1
                if not payload["data"] or not isinstance(total, int) or page >= total:
                    break
        return result

    def _add(self, feed: str, ev, result: FetchResult) -> None:
        if not isinstance(ev, dict):
            result.drop("bad_entry")
            return
        ts = ev.get("timestamp")
        if not isinstance(ts, (int, float)) or ts <= 0:
            result.drop("no_timestamp")
            return
        ts = int(ts) * 1000 if ts < 10**11 else int(ts)   # tolerate seconds
        result.seen_ts(ts)
        key = ev.get("key") or ""
        raw_id = ev.get("id") or hashlib.sha1(json.dumps(ev, sort_keys=True).encode()).hexdigest()
        drop = {p.lower() for p in self.redact.get(key, ())}
        fields = flatten_params(ev.get("parameters"), drop)
        params = ev.get("parameters")
        if isinstance(params, dict) and drop:
            params = {k: v for k, v in params.items() if str(k).lower() not in drop}
        title = ev.get("title_raw") or key or "event"
        sentence = render_message(ev.get("message_raw"), params)       # `params` already has redactions applied
        summary = " ".join(f"{k[2:]}={fields[k]}" for k in SUMMARY if k in fields)
        record = {
            "_time": iso_from_ms(ts),
            "_msg": sentence or (f"{title} | {summary}" if summary else str(title)),
            "source": self.source,
            "instance": self.instance,
            "feed": feed,
            "category": ev.get("category"),
            "subcategory": ev.get("subcategory"),
            "key": key,
            "severity": ev.get("severity"),
            "status": ev.get("status"),
            "title": ev.get("title_raw"),
            "message": sentence or None,
            "event_id": raw_id,
        }
        record.update(fields)
        record["params_json"] = json.dumps(params, separators=(",", ":"), ensure_ascii=False)
        result.entries.append(Entry(f"{feed}:{raw_id}", ts, record))



def _text(value) -> Optional[str]:
    value = str(value).strip() if value is not None else ""
    return value or None


class UnifiFlowsSource(UnifiSource):
    """UniFi traffic flows: every connection the gateway saw, allowed or blocked.

    Uses the same login as the system-log source. UniFi returns newest first and stamps each flow with
    its end time, which is the position and record time used here.
    """
    source = "flows"
    instance = "unifi"

    def fetch(self, position: Optional[int]) -> FetchResult:
        result = FetchResult()
        end_ms = int(self.now() * 1000)
        if position is None:
            start_ms = end_ms - self.cfg.unifi_flows_backfill_hours * 3600 * 1000
        else:
            start_ms = max(0, position - OVERLAP_MS)
        path = f"/proxy/network/v2/api/site/{self.cfg.unifi_site}/traffic-flows"
        page = 0
        while page < MAX_PAGES:
            payload = self._post(path, {"timestampFrom": start_ms, "timestampTo": end_ms,
                                        "pageNumber": page, "pageSize": PAGE_SIZE})
            for row in payload["data"]:
                self._add_flow(row, result)
            total = payload.get("total_page_count")
            page += 1
            if not payload["data"] or not isinstance(total, int) or page >= total:
                break
        return result

    def _add_flow(self, row, result: FetchResult) -> None:
        if not isinstance(row, dict):
            result.drop("bad_entry")
            return
        ts = row.get("time")
        if not isinstance(ts, (int, float)) or ts <= 0:
            result.drop("no_timestamp")
            return
        ts = int(ts)
        result.seen_ts(ts)
        src, dst = row.get("source") or {}, row.get("destination") or {}
        data = row.get("traffic_data") or {}
        domains = dst.get("domains") or []
        policies = ", ".join(p["name"] for p in row.get("policies") or [] if isinstance(p, dict) and p.get("name"))
        flow_id = str(row.get("id") or hashlib.sha1(json.dumps(row, sort_keys=True).encode()).hexdigest())
        record = {
            "_time": iso_from_ms(ts),
            "source": self.source,
            "instance": self.instance,
            "action": _text(row.get("action")),
            "client_ip": _text(src.get("ip")),
            "src_network": _text((row.get("in") or {}).get("network_name")),
            "src_zone": _text(src.get("zone_name")),
            "dst_domain": _text(domains[0]) if domains else None,
            "dst_ip": _text(dst.get("ip")),
            "dst_port": dst.get("port"),
            "dst_country": _text(dst.get("region")),
            "dst_zone": _text(dst.get("zone_name")),
            "dst_network": _text((row.get("out") or {}).get("network_name")),
            "protocol": _text(row.get("protocol")),
            "service": _text(row.get("service")),
            "direction": _text(row.get("direction")),
            "risk": _text(row.get("risk")),
            "policy": policies or None,
            "bytes_tx": data.get("bytes_tx"),
            "bytes_rx": data.get("bytes_rx"),
            "bytes_total": data.get("bytes_total"),
            "packets_total": data.get("packets_total"),
            "count": row.get("count"),
            "duration_ms": row.get("duration_milliseconds"),
            "flow_id": flow_id,
        }
        # On local (inter-VLAN) flows UniFi puts the OTHER device's name and MAC on the source; only the IP
        # is the real sender. So name the client only for flows that leave the network.
        who = "client" if row.get("direction") != "local" else "peer"
        record[who] = _text(src.get("client_name") or src.get("host_name"))
        record[f"{who}_mac"] = _text(src.get("mac"))
        target = record["dst_domain"] or record["dst_ip"] or "unknown"
        if record["dst_port"] is not None:
            target += f":{record['dst_port']}"
        if record["service"]:
            target += f" ({record['service']})"
        msg = f"{record.get('client') or record.get('client_ip') or 'unknown'}: {record['action'] or 'seen'} to {target}"
        record["_msg"] = msg + (f" by {record['policy']}" if record["policy"] else "")
        record = {k: v for k, v in record.items() if v is not None}
        result.entries.append(Entry(flow_id, ts, record))
