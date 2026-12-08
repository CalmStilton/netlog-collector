"""Synthetic payload builders. All hosts, names and addresses here are invented."""
import pytest

from netlog_collector.config import AdGuardInstance
from netlog_collector.entry import iso_from_ms


@pytest.fixture
def inst():
    return AdGuardInstance("primary", "http://adguard.test:3000", "reader", "s3cret")


def agh_entry(time="2026-01-02T03:04:05.123456789Z", client="10.0.0.5", domain="example.com.",
              qtype="A", reason="NotFilteredNotFound", name="laptop", rule=None, answer="93.184.216.34"):
    e = {
        "time": time, "client": client, "client_info": {"name": name},
        "question": {"name": domain, "type": qtype, "class": "IN"},
        "reason": reason, "status": "NOERROR", "upstream": "9.9.9.9:53",
        "elapsedMs": "12.5", "cached": False,
        "answer": [{"type": qtype, "value": answer}] if answer else [],
        "rules": [{"filter_list_id": 7, "text": rule}] if rule else [],
    }
    return e


def agh_page(entries):
    return {"data": entries, "oldest": entries[-1]["time"] if entries else ""}


def unifi_event(i=1, ts=1_767_000_000_000, key="TRAFFIC_BLOCKED_KNOWN_SOURCE_CLIENT",
                title="Blocked by Firewall", params=None):
    return {
        "id": f"00000000-0000-0000-0000-{i:012d}", "timestamp": ts, "category": "SECURITY",
        "subcategory": "SECURITY_FIREWALL", "key": key, "severity": "MEDIUM", "status": "NEW",
        "title_raw": title, "message_raw": "{SRC_CLIENT} was blocked from accessing {DST_IP} by {TRIGGER}.",
        "parameters": params if params is not None else {
            "SRC_CLIENT": {"id": "aa:bb", "name": "Thermostat", "ip": "10.0.0.9", "hostname": "therm"},
            "DST_IP": {"id": "1.2.3.4", "name": "1.2.3.4", "not_actionable": True},
            "TRIGGER": {"id": "x", "name": "Block IoT"},
        },
    }


def unifi_flow(i=1, time=1_767_000_000_000, action="allowed", client="Living room TV", domains=("cdn.example.net",),
               policies=("Allow All Traffic",), src_net="IoT ", dst_zone="External", region="GB", port=443,
               service="HTTPS", bytes_tx=7000, bytes_rx=12000, direction="outgoing"):
    """A traffic-flows row shaped like UniFi Network 11's, with invented hosts and addresses."""
    return {
        "action": action, "count": 1, "direction": direction, "duration_milliseconds": 4000,
        "flow_start_time": time - 4000, "flow_end_time": time, "time": time,
        "id": f"cache-00000000-0000-0000-0000-{i:012d}", "protocol": "TCP", "risk": "low", "service": service,
        "destination": {"domains": list(domains), "id": "x", "ip": "203.0.113.9", "port": port, "region": region,
                        "zone_id": "z1", "zone_name": dst_zone},
        "in": {"network_id": "n1", "network_name": src_net},
        "out": {"network_id": "n2", "network_name": "WAN"},
        "policies": [{"id": f"p{k}", "internal_type": "FIREWALL_POLICY", "name": n, "type": "FIREWALL"}
                     for k, n in enumerate(policies)],
        "source": {"client_name": client, "host_name": "tv", "id": "aa:bb:cc:dd:ee:ff", "ip": "10.0.0.7",
                   "mac": "aa:bb:cc:dd:ee:ff", "network_name": src_net, "port": 51000, "zone_name": "IoT",
                   "client_oui": "Acme"},
        "traffic_data": {"bytes_rx": bytes_rx, "bytes_tx": bytes_tx, "bytes_total": bytes_rx + bytes_tx,
                         "packets_rx": 10, "packets_tx": 9, "packets_total": 19},
    }


def unifi_page(events, page=0, total=1):
    return {"data": events, "page_number": page, "total_page_count": total,
            "total_element_count": len(events)}


def add_single_page(responses_mod, url, entries):
    """Serve `entries` for the first request and an empty page for any older_than request."""
    import json

    def cb(request):
        if request.params.get("older_than"):
            return 200, {}, json.dumps({"data": [], "oldest": ""})
        return 200, {}, json.dumps(agh_page(entries))

    responses_mod.add_callback(responses_mod.GET, url, callback=cb)


class FakeSink:
    def __init__(self, fail_on=None):
        self.batches, self.fail_on, self.calls = [], fail_on, 0

    def send(self, records):
        self.calls += 1
        if self.fail_on is not None and self.calls == self.fail_on:
            from netlog_collector.sink import SinkError
            raise SinkError("down")
        self.batches.append(list(records))

    @property
    def records(self):
        return [r for b in self.batches for r in b]


class FakeStop:
    """Stands in for threading.Event: stops after n waits and records the wait times."""
    def __init__(self, n):
        self.n, self.waits = n, []

    def is_set(self):
        return len(self.waits) >= self.n

    def wait(self, t):
        self.waits.append(t)


__all__ = ["iso_from_ms"]


def cf_group(bucket="2026-12-05T04:00:00Z", host="app.example.test", ip="203.0.113.7", country="GB", status=200,
             path="/", security="unknown", count=3, size=1200, content_type=None):
    """One httpRequestsAdaptiveGroups row, shaped like Cloudflare's GraphQL reply (invented values)."""
    return {"count": count, "sum": {"edgeResponseBytes": size},
            "dimensions": {"datetimeFiveMinutes": bucket, "clientRequestHTTPHost": host, "clientIP": ip,
                           "clientCountryName": country, "edgeResponseStatus": status, "clientRequestPath": path,
                           "securitySource": security, "edgeResponseContentTypeName": content_type}}


def cf_reply(groups):
    return {"data": {"viewer": {"zones": [{"httpRequestsAdaptiveGroups": groups}]}}, "errors": None}


def meraki_ap(serial="Q2AA-0001-AAAA", name="Hall AP", status="online", net_id="N_100", net_name="Home Wi-Fi"):
    """One organisations/devices/availabilities row (invented serials and names)."""
    return {"serial": serial, "name": name, "mac": "00:11:22:33:44:55", "status": status, "productType": "wireless",
            "network": {"id": net_id, "name": net_name}, "tags": []}


def meraki_signal(mac="AA:BB:CC:00:00:01", rssi=-60, snr=35, net_id="N_100"):
    """One wireless/devices/signalQuality/byClient row (invented)."""
    return {"client": {"id": "k" + mac[-2:], "mac": mac}, "network": {"id": net_id, "name": "Home Wi-Fi"},
            "rssi": rssi, "snr": snr}


def meraki_client(mac="AA:BB:CC:00:00:01", name="Pixel phone", ssid="Family", ap_serial="Q2AA-0001-AAAA",
                  ap_name="Hall AP", status="Online", connection="Wireless", ip="10.0.0.21", vlan=10, sent=12, recv=340):
    """One networks/clients row for a client on Wi-Fi (invented)."""
    return {"id": "k" + mac[-2:], "mac": mac, "description": name, "ip": ip, "ssid": ssid, "vlan": str(vlan),
            "status": status, "recentDeviceSerial": ap_serial, "recentDeviceName": ap_name,
            "recentDeviceConnection": connection, "manufacturer": "Acme", "os": "Android",
            "usage": {"sent": sent, "recv": recv}}
