"""Cisco Meraki dashboard source: which Wi-Fi clients are on which access point, and whether the APs are up.

Reads the dashboard API with a read-only key (GET only). Every poll writes a snapshot: one `ap` record per wireless
access point and one `client` record per client that is online on Wi-Fi. It also publishes gauges (clients per AP, per
SSID, and whether each AP is up) for /metrics, so a chart or alert does not need to query the logs.
"""
from __future__ import annotations

import logging
import time
from typing import Optional
from urllib.parse import urljoin, urlsplit

import requests

from .config import Config
from .entry import Entry, FetchResult, SourceError, iso_from_ms

log = logging.getLogger(__name__)

PER_PAGE = 1000
MAX_PAGES = 20           # per list; a home or small-office organisation needs one
MAX_REDIRECTS = 3        # the API answers api.<domain> with a redirect to the shard that holds the organisation
UP_STATUSES = ("online", "alerting")      # alerting = reachable, with a warning; offline and dormant = not up


def _text(value) -> str:
    return str(value).strip() if value is not None else ""


def _domain(host: str) -> str:
    """The last two labels of a host name (api.meraki.com and n123.meraki.com both give meraki.com)."""
    return ".".join((host or "").lower().split(".")[-2:])


class MerakiSource:
    source = "meraki"
    instance = "dashboard"
    # A snapshot source: the saved position is only the time of the last poll. Record ids carry the poll time.

    def __init__(self, cfg: Config, session: requests.Session | None = None, now=time.time, timeout: int = 30):
        self.cfg = cfg
        self.interval = cfg.meraki_poll_interval
        self.session = session or requests.Session()
        self.now, self.timeout = now, timeout
        self.base = cfg.meraki_base_url
        self._org: Optional[str] = cfg.meraki_org_id or None
        self._network_names: Optional[dict] = None

    # --- talking to the API ------------------------------------------------------------
    def _get_page(self, url: str, params: Optional[dict]):
        """One GET that follows redirects itself: `requests` drops the Authorization header when a redirect changes
        host, and the API's redirect does. The key is only ever sent to the configured domain."""
        allowed = _domain(urlsplit(self.base).hostname)
        headers = {"Authorization": f"Bearer {self.cfg.meraki_api_key}", "Accept": "application/json"}
        for _ in range(MAX_REDIRECTS + 1):
            try:
                resp = self.session.get(url, params=params, headers=headers, timeout=self.timeout,
                                        allow_redirects=False)
            except requests.RequestException as exc:
                raise SourceError(f"Meraki request failed ({type(exc).__name__})") from exc
            if resp.status_code in (301, 302, 303, 307, 308):
                target = urljoin(url, resp.headers.get("Location", ""))
                parts = urlsplit(target)
                if parts.scheme != "https" or _domain(parts.hostname) != allowed:
                    raise SourceError("Meraki redirected to another domain; the API key was not sent there")
                if parts.query:
                    params = None            # the redirect already carries the query
                url = target
                continue
            return resp
        raise SourceError("Meraki redirected too many times")

    def _get(self, path: str, params: Optional[dict] = None) -> list:
        """GET a list endpoint and follow its Link: rel=next pages."""
        out: list = []
        url = self.base + path
        for _ in range(MAX_PAGES):
            resp = self._get_page(url, params)
            if resp.status_code == 401:
                raise SourceError("Meraki rejected the API key (HTTP 401)")
            if resp.status_code == 403:
                raise SourceError("Meraki refused access (HTTP 403): is the dashboard API enabled for the "
                                  "organisation, and does this key's user have access?")
            if resp.status_code == 429:
                raise SourceError("Meraki rate limit reached (HTTP 429); will retry")
            if resp.status_code != 200:
                raise SourceError(f"Meraki returned HTTP {resp.status_code} for {path}")
            try:
                page = resp.json()
            except ValueError as exc:
                raise SourceError("Meraki reply is not JSON") from exc
            if not isinstance(page, list):
                raise SourceError(f"Meraki reply for {path} is not a list (shape changed?)")
            out.extend(page)
            nxt = (resp.links.get("next") or {}).get("url")
            if not nxt:
                return out
            url, params = nxt, None
        log.warning("meraki: stopped reading %s after %d pages", path, MAX_PAGES)
        return out

    def _org_id(self) -> str:
        if self._org is None:
            orgs = [o for o in self._get("/organizations") if isinstance(o, dict) and o.get("id")]
            if len(orgs) != 1:
                raise SourceError(f"this API key sees {len(orgs)} organisations; set MERAKI_ORG_ID to pick one")
            self._org = str(orgs[0]["id"])
        return self._org

    def _names(self, org: str) -> dict:
        """Network id to name. The availabilities reply carries only the id. Read once; names rarely change."""
        if self._network_names is None:
            self._network_names = {_text(n.get("id")): _text(n.get("name"))
                                   for n in self._get(f"/organizations/{org}/networks", {"perPage": PER_PAGE})
                                   if isinstance(n, dict) and n.get("id")}
        return self._network_names

    # --- one snapshot ------------------------------------------------------------------
    def fetch(self, position: Optional[int]) -> FetchResult:
        result = FetchResult()
        now_ms = int(self.now() * 1000)
        poll = now_ms // 1000 * 1000
        org = self._org_id()

        names = self._names(org)
        aps: dict = {}
        networks: dict = {}
        for item in self._get(f"/organizations/{org}/devices/availabilities",
                              {"productTypes[]": "wireless", "perPage": PER_PAGE}):
            serial = _text(item.get("serial")) if isinstance(item, dict) else ""
            if not serial:
                result.drop("malformed_device")
                continue
            net = item.get("network") if isinstance(item.get("network"), dict) else {}
            aps[serial] = {"name": _text(item.get("name")) or serial, "mac": _text(item.get("mac")),
                           "status": _text(item.get("status")).lower() or "unknown",
                           "network": _text(net.get("name")) or names.get(_text(net.get("id")), ""),
                           "network_id": _text(net.get("id")), "clients": 0}
            if aps[serial]["network_id"]:
                networks[aps[serial]["network_id"]] = True

        clients, ssids = [], {}
        # "Online" clients seen within twice the poll interval; the status field is checked again below.
        timespan = max(self.interval * 2, 300)
        for net_id in networks:
            for item in self._get(f"/networks/{net_id}/clients",
                                  {"timespan": timespan, "perPage": PER_PAGE, "statuses[]": "Online"}):
                rec = self._client(item, aps, poll, result)
                if rec:
                    clients.append(rec)
                    ssids[rec["ssid"]] = ssids.get(rec["ssid"], 0) + 1
        signal = self._signal(org, result)
        snr_by_ap: dict = {}
        rssi_by_ap: dict = {}
        for rec in clients:
            reading = signal.get(rec["client_mac"])
            if reading:
                rec.update(reading)
                if rec["ap_serial"] in aps:
                    snr_by_ap.setdefault(rec["ap_serial"], []).append(reading["snr"])
                    rssi_by_ap.setdefault(rec["ap_serial"], []).append(reading["rssi"])
            ap = aps.get(rec["ap_serial"])
            if ap:
                ap["clients"] += 1

        for serial, ap in sorted(aps.items()):
            up = ap["status"] in UP_STATUSES
            result.entries.append(Entry(
                id=f"{poll}|ap|{serial}", ts_ms=poll,
                record={"_time": iso_from_ms(poll), "_msg": f"{ap['name']}: {ap['status']}, {ap['clients']} Wi-Fi clients",
                        "source": self.source, "instance": self.instance, "feed": "ap", "ap_name": ap["name"],
                        "ap_serial": serial, "ap_mac": ap["mac"], "ap_status": ap["status"],
                        "ap_up": "yes" if up else "no", "network": ap["network"], "clients": ap["clients"],
                        **({"snr_avg": round(sum(snr_by_ap[serial]) / len(snr_by_ap[serial]), 1),
                            "rssi_avg": round(sum(rssi_by_ap[serial]) / len(rssi_by_ap[serial]), 1)}
                           if serial in snr_by_ap else {})}))
        for rec in clients:
            result.entries.append(Entry(id=f"{poll}|client|{rec['client_mac']}|{rec['ap_serial']}", ts_ms=poll,
                                        record={"_time": iso_from_ms(poll), "source": self.source,
                                                "instance": self.instance, "feed": "client", **rec}))

        result.gauges = (
            [("netlog_meraki_ap_clients", {"ap_name": a["name"], "ap_serial": s}, a["clients"]) for s, a in aps.items()]
            + [("netlog_meraki_ap_up", {"ap_name": a["name"], "ap_serial": s}, 1 if a["status"] in UP_STATUSES else 0)
               for s, a in aps.items()]
            + [("netlog_meraki_ssid_clients", {"ssid": name}, count) for name, count in ssids.items()]
            + [("netlog_meraki_ap_snr_db", {"ap_name": aps[s]["name"], "ap_serial": s}, sum(v) / len(v))
               for s, v in snr_by_ap.items()]
            + [("netlog_meraki_ap_rssi_dbm", {"ap_name": aps[s]["name"], "ap_serial": s}, sum(v) / len(v))
               for s, v in rssi_by_ap.items()])
        result.seen_ts(poll)
        return result

    def _signal(self, org: str, result: FetchResult) -> dict:
        """Average signal per client (lower-case MAC -> {"rssi": dBm, "snr": dB}) from the organisation-wide signal
        quality list. It is a beta endpoint, so a failure here is counted and skipped: the poll still succeeds without
        signal readings."""
        try:
            rows = self._get(f"/organizations/{org}/wireless/devices/signalQuality/byClient",
                             {"timespan": max(self.interval * 2, 600), "perPage": PER_PAGE})
        except SourceError as exc:
            log.warning("meraki: signal quality unavailable this poll (%s)", exc)
            result.drop("signal_unavailable")
            return {}
        out: dict = {}
        for row in rows:
            client = row.get("client") if isinstance(row, dict) and isinstance(row.get("client"), dict) else {}
            mac = _text(client.get("mac")).lower()
            rssi, snr = (row.get("rssi"), row.get("snr")) if isinstance(row, dict) else (None, None)
            if rssi is None or snr is None:
                if not mac:
                    result.drop("malformed_signal")
                continue                              # a client with no reading yet: nothing to average
            if not mac or isinstance(rssi, bool) or isinstance(snr, bool) \
                    or not isinstance(rssi, (int, float)) or not isinstance(snr, (int, float)):
                result.drop("malformed_signal")
                continue
            out[mac] = {"rssi": rssi, "snr": snr}
        return out

    @staticmethod
    def _client(item, aps: dict, poll: int, result: FetchResult) -> Optional[dict]:
        """A flat record for one online Wi-Fi client; None for wired clients, offline ones and malformed rows."""
        if not isinstance(item, dict) or not _text(item.get("mac")):
            result.drop("malformed_client")
            return None
        ssid = _text(item.get("ssid"))
        connection = _text(item.get("recentDeviceConnection")).lower()
        if not ssid or connection == "wired" or _text(item.get("status")).lower() not in ("", "online"):
            return None
        serial = _text(item.get("recentDeviceSerial"))
        ap_name = aps.get(serial, {}).get("name") or _text(item.get("recentDeviceName")) or serial
        usage = item.get("usage") if isinstance(item.get("usage"), dict) else {}
        name = _text(item.get("description")) or _text(item.get("manufacturer")) or "(unnamed)"
        rec = {"client_mac": _text(item.get("mac")).lower(), "client_ip": _text(item.get("ip")), "client": name,
               "ssid": ssid, "vlan": _text(item.get("vlan")), "ap_name": ap_name, "ap_serial": serial,
               "os": _text(item.get("os")), "manufacturer": _text(item.get("manufacturer")),
               "sent_kb": usage.get("sent") or 0, "recv_kb": usage.get("recv") or 0}
        rec["_msg"] = f"{name} on {ssid} via {ap_name}"
        return rec
