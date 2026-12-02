import json

import pytest
import responses

from netlog_collector.config import from_env
from netlog_collector.entry import SourceError
from netlog_collector.unifi import PAGE_SIZE, UnifiFlowsSource
from tests.conftest import unifi_flow, unifi_page

BASE = "https://gw.test"
LOGIN = f"{BASE}/api/auth/login"
FLOWS = f"{BASE}/proxy/network/v2/api/site/default/traffic-flows"
NOW = 1_767_100_000.0


def make(**extra):
    env = {"UNIFI_URL": BASE, "UNIFI_USER": "ro", "UNIFI_PASS": "hunter2", "UNIFI_FLOWS": "true", **extra}
    return UnifiFlowsSource(from_env(env), now=lambda: NOW)


def login():
    responses.add(responses.POST, LOGIN, status=200, headers={"X-CSRF-Token": "tok"}, json={})


def one(flow):
    login()
    responses.add(responses.POST, FLOWS, json=unifi_page([flow]))
    res = make().fetch(None)
    assert len(res.entries) == 1
    return res.entries[0]


@responses.activate
def test_flow_becomes_a_flat_record():
    entry = one(unifi_flow(1))
    rec = entry.record
    assert (rec["source"], rec["instance"]) == ("flows", "unifi")
    assert rec["_time"] == "2025-12-29T09:20:00.000Z"
    assert rec["action"] == "allowed" and rec["client"] == "Living room TV" and rec["client_ip"] == "10.0.0.7"
    assert rec["src_network"] == "IoT" and rec["src_zone"] == "IoT"
    assert rec["dst_domain"] == "cdn.example.net" and rec["dst_ip"] == "203.0.113.9" and rec["dst_port"] == 443
    assert rec["dst_country"] == "GB" and rec["dst_zone"] == "External" and rec["service"] == "HTTPS"
    assert rec["policy"] == "Allow All Traffic" and rec["protocol"] == "TCP" and rec["direction"] == "outgoing"
    assert rec["bytes_tx"] == 7000 and rec["bytes_rx"] == 12000 and rec["bytes_total"] == 19000
    assert rec["flow_id"] == "cache-00000000-0000-0000-0000-000000000001"
    assert entry.id == rec["flow_id"] and entry.ts_ms == 1_767_000_000_000
    assert rec["_msg"] == "Living room TV: allowed to cdn.example.net:443 (HTTPS) by Allow All Traffic"


@responses.activate
def test_local_flows_trust_the_ip_not_the_name_or_mac():
    """UniFi puts the OTHER device's name and MAC on a local flow's source; the IP is the real sender."""
    rec = one(unifi_flow(1, direction="local", client="Salt lamp", domains=(), dst_zone="IoT")).record
    assert rec["client_ip"] == "10.0.0.7" and "client" not in rec and "client_mac" not in rec
    assert rec["peer"] == "Salt lamp" and rec["peer_mac"] == "aa:bb:cc:dd:ee:ff"
    assert rec["_msg"].startswith("10.0.0.7: allowed to 203.0.113.9:443")
    assert rec["direction"] == "local"


@responses.activate
def test_outgoing_flows_keep_the_client_name_and_mac():
    rec = one(unifi_flow(1)).record
    assert rec["client"] == "Living room TV" and rec["client_mac"] == "aa:bb:cc:dd:ee:ff"
    assert "peer" not in rec and "peer_mac" not in rec


@responses.activate
def test_record_time_is_the_flow_end_time():
    rec = one(unifi_flow(1, time=1_767_000_123_456)).record
    assert rec["_time"] == "2025-12-29T09:22:03.456Z"


@responses.activate
def test_no_domain_falls_back_to_ip_in_the_message():
    rec = one(unifi_flow(1, domains=())).record
    assert "dst_domain" not in rec
    assert rec["_msg"] == "Living room TV: allowed to 203.0.113.9:443 (HTTPS) by Allow All Traffic"


@responses.activate
def test_several_policies_are_joined_and_blocked_flows_say_blocked():
    rec = one(unifi_flow(1, action="blocked", policies=("B1 Block IoT", "Other"))).record
    assert rec["policy"] == "B1 Block IoT, Other" and rec["action"] == "blocked"
    assert "blocked to" in rec["_msg"]


@responses.activate
def test_missing_pieces_do_not_crash_and_empty_values_are_omitted():
    login()
    sparse = {"id": "cache-x", "time": 1_767_000_000_000, "action": "allowed"}
    responses.add(responses.POST, FLOWS, json=unifi_page([sparse]))
    rec = make().fetch(None).entries[0].record
    assert rec["action"] == "allowed" and rec["flow_id"] == "cache-x"
    assert all(v is not None and v != "" for v in rec.values())


@responses.activate
def test_first_run_uses_flows_backfill_hours_then_overlaps_the_position():
    login()
    responses.add(responses.POST, FLOWS, json=unifi_page([]))
    src = make(UNIFI_FLOWS_BACKFILL_HOURS="2")
    src.fetch(None)
    body = json.loads(responses.calls[1].request.body)
    assert body["timestampTo"] == int(NOW * 1000) and body["timestampFrom"] == int(NOW * 1000) - 2 * 3600 * 1000
    assert body["pageSize"] == PAGE_SIZE and body["pageNumber"] == 0
    src.fetch(1_767_050_000_000)
    assert json.loads(responses.calls[-1].request.body)["timestampFrom"] == 1_767_050_000_000 - 300_000


@responses.activate
def test_pages_until_total_page_count():
    login()
    pages = {n: unifi_page([unifi_flow(n + 1)], n, 3) for n in range(3)}
    responses.add_callback(responses.POST, FLOWS,
                          callback=lambda r: (200, {}, json.dumps(pages[json.loads(r.body)["pageNumber"]])))
    assert len(make().fetch(None).entries) == 3


@responses.activate
def test_rows_without_a_time_are_dropped_and_counted():
    login()
    bad = unifi_flow(2)
    del bad["time"]
    responses.add(responses.POST, FLOWS, json=unifi_page([unifi_flow(1), bad, "junk"]))
    res = make().fetch(None)
    assert len(res.entries) == 1 and res.drops == {"no_timestamp": 1, "bad_entry": 1}


@responses.activate
def test_unexpected_shape_raises():
    login()
    responses.add(responses.POST, FLOWS, json={"unexpected": True})
    with pytest.raises(SourceError, match="shape"):
        make().fetch(None)


def test_main_builds_the_flows_source_only_when_enabled():
    from netlog_collector.__main__ import build_sources
    env = {"UNIFI_URL": BASE, "UNIFI_USER": "ro", "UNIFI_PASS": "x"}
    names = [f"{s.source}/{s.instance}" for s in build_sources(from_env(env))]
    assert names == ["unifi/unifi"]
    names = [f"{s.source}/{s.instance}" for s in build_sources(from_env({**env, "UNIFI_FLOWS": "true"}))]
    assert names == ["unifi/unifi", "flows/unifi"]
