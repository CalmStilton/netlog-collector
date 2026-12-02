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
