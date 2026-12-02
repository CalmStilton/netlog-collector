import json

import pytest
import requests
import responses

from netlog_collector.config import from_env
from netlog_collector.entry import SourceError
from netlog_collector.unifi import PAGE_SIZE, UnifiSource, flatten_params, render_message
from tests.conftest import unifi_event, unifi_page

BASE = "https://gw.test"
LOGIN = f"{BASE}/api/auth/login"
ALL = f"{BASE}/proxy/network/v2/api/site/default/system-log/all"
THREAT = f"{BASE}/proxy/network/v2/api/site/default/system-log/threat-alert"
NOW = 1_767_100_000.0


def make(**extra):
    env = {"UNIFI_URL": BASE, "UNIFI_USER": "ro", "UNIFI_PASS": "hunter2", **extra}
    return UnifiSource(from_env(env), now=lambda: NOW)


def login(csrf="tok1", status=200):
    responses.add(responses.POST, LOGIN, status=status, headers={"X-CSRF-Token": csrf}, json={})


@responses.activate
def test_login_sends_csrf_and_builds_records():
    login()
    responses.add(responses.POST, ALL, json=unifi_page([unifi_event(1)]))
    responses.add(responses.POST, THREAT, json=unifi_page([]))
    res = make().fetch(None)
    assert json.loads(responses.calls[0].request.body)["username"] == "ro"
    assert responses.calls[1].request.headers["X-CSRF-Token"] == "tok1"
    rec = res.entries[0].record
    assert rec["key"] == "TRAFFIC_BLOCKED_KNOWN_SOURCE_CLIENT" and rec["feed"] == "all"
    assert rec["p_src_client"] == "Thermostat" and rec["p_src_client_ip"] == "10.0.0.9"
    assert rec["p_src_client_host"] == "therm" and rec["p_dst_ip"] == "1.2.3.4" and rec["p_trigger"] == "Block IoT"
    assert rec["_msg"] == "Thermostat was blocked from accessing 1.2.3.4 by Block IoT."
    assert rec["title"] == "Blocked by Firewall" and rec["message"] == rec["_msg"]
    assert json.loads(rec["params_json"])["TRIGGER"]["name"] == "Block IoT"
    assert res.entries[0].id == "all:00000000-0000-0000-0000-000000000001"


@responses.activate
def test_first_run_uses_backfill_window_and_later_runs_overlap():
    login()
    responses.add(responses.POST, ALL, json=unifi_page([]))
    responses.add(responses.POST, THREAT, json=unifi_page([]))
    src = make(UNIFI_BACKFILL_HOURS="2")
    src.fetch(None)
    body = json.loads(responses.calls[1].request.body)
    assert body["timestampTo"] == int(NOW * 1000) and body["timestampFrom"] == int(NOW * 1000) - 2 * 3600 * 1000
    assert body["pageSize"] == PAGE_SIZE and body["pageNumber"] == 0
    src.fetch(1_767_050_000_000)
    body = json.loads(responses.calls[-2].request.body)
    assert body["timestampFrom"] == 1_767_050_000_000 - 300_000


@responses.activate
def test_pages_until_total_page_count():
    login()
    pages = {0: unifi_page([unifi_event(1)], 0, 3), 1: unifi_page([unifi_event(2)], 1, 3), 2: unifi_page([unifi_event(3)], 2, 3)}
    responses.add_callback(responses.POST, ALL, callback=lambda r: (200, {}, json.dumps(pages[json.loads(r.body)["pageNumber"]])))
    responses.add(responses.POST, THREAT, json=unifi_page([]))
    assert len(make().fetch(None).entries) == 3


@responses.activate
def test_relogin_on_403_then_succeeds():
    login("first")
    state = {"n": 0}

    def cb(request):
        state["n"] += 1
        if state["n"] == 1:
            return 403, {}, "{}"
        return 200, {}, json.dumps(unifi_page([unifi_event(1)]))

    responses.add_callback(responses.POST, ALL, callback=cb)
    responses.add(responses.POST, THREAT, json=unifi_page([]))
    res = make().fetch(None)
    assert len(res.entries) == 1
    logins = [c for c in responses.calls if c.request.url == LOGIN]
    assert len(logins) == 2


@responses.activate
def test_updated_csrf_header_is_used():
    login("one")
    responses.add(responses.POST, ALL, json=unifi_page([]), headers={"X-Updated-CSRF-Token": "two"})
    responses.add(responses.POST, THREAT, json=unifi_page([]))
    make().fetch(None)
    assert responses.calls[2].request.headers["X-CSRF-Token"] == "two"


@responses.activate
def test_login_failure_raises_without_leaking_password():
    login(status=401)
    with pytest.raises(SourceError) as exc:
        make().fetch(None)
    assert "401" in str(exc.value) and "hunter2" not in str(exc.value)


@responses.activate
def test_unexpected_shape_raises():
    login()
    responses.add(responses.POST, ALL, json={"unexpected": True})
    with pytest.raises(SourceError, match="shape"):
        make().fetch(None)


@responses.activate
def test_server_error_and_network_error_raise():
    login()
    responses.add(responses.POST, ALL, status=500)
    with pytest.raises(SourceError, match="500"):
        make().fetch(None)


@responses.activate
def test_network_error_raises():
    responses.add(responses.POST, LOGIN, body=requests.ConnectionError("boom"))
    with pytest.raises(SourceError, match="login failed"):
        make().fetch(None)


@responses.activate
def test_redaction_drops_the_named_parameter_everywhere():
    login()
    ev = unifi_event(1, key="TRAFFIC_ROUTING_STARTED", params={
        "CLIENT": {"name": "Phone", "ip": "10.0.0.7"}, "TRIGGER": {"name": "Private route"}})
    responses.add(responses.POST, ALL, json=unifi_page([ev]))
    responses.add(responses.POST, THREAT, json=unifi_page([]))
    res = make(UNIFI_REDACT="TRAFFIC_ROUTING_STARTED:TRIGGER").fetch(None)
    rec = res.entries[0].record
    assert "p_trigger" not in rec and "Private route" not in json.dumps(rec)
    assert rec["p_client"] == "Phone"


@responses.activate
def test_entries_without_timestamp_are_dropped_and_seconds_are_tolerated():
    login()
    good_seconds = unifi_event(2, ts=1_767_000_000)
    bad = unifi_event(3); bad["timestamp"] = None
    responses.add(responses.POST, ALL, json=unifi_page([bad, good_seconds, "junk"]))
    responses.add(responses.POST, THREAT, json=unifi_page([]))
    res = make().fetch(None)
    assert len(res.entries) == 1 and res.entries[0].ts_ms == 1_767_000_000_000
    assert res.drops == {"no_timestamp": 1, "bad_entry": 1}


@responses.activate
def test_threat_feed_is_tagged_and_ids_do_not_collide_across_feeds():
    login()
    e = unifi_event(1, key="THREAT_HONEYPOT", title="Honeypot hit")
    responses.add(responses.POST, ALL, json=unifi_page([e]))
    responses.add(responses.POST, THREAT, json=unifi_page([e]))
    res = make().fetch(None)
    assert {x.record["feed"] for x in res.entries} == {"all", "threat-alert"}
    assert len({x.id for x in res.entries}) == 2


def test_flatten_params_shapes():
    out = flatten_params({"A": {"name": "n", "ip": "1.1.1.1", "hostname": "h"}, "B": 5, "C": [1, 2],
                          "D": {"id": "only"}, "E": None, "TRIGGER": {"name": "t"}}, {"trigger"})
    assert out == {"p_a": "n", "p_a_ip": "1.1.1.1", "p_a_host": "h", "p_b": 5, "p_c": "[1,2]"}
    assert flatten_params("nope", set()) == {}


def test_render_message_fills_placeholders():
    params = {"ADMIN": {"name": "alice"}, "IP": {"id": "x", "name": "10.0.0.2"},
              "SETTING_NAME": {"display_property_value": "Syslog", "id": "k"}, "SECTION": {"id": "firewall"},
              "COUNT": 3}
    out = render_message("{ADMIN} made {COUNT} changes to {SETTING_NAME} in {SECTION}. From {IP}. {MISSING}", params)
    assert out == "alice made 3 changes to Syslog in firewall. From 10.0.0.2. {MISSING}"
    assert render_message(None, params) == "" and render_message("plain", None) == "plain"


@responses.activate
def test_message_falls_back_to_title_and_summary_without_a_template():
    login()
    ev = unifi_event(1)
    ev["message_raw"] = None
    responses.add(responses.POST, ALL, json=unifi_page([ev]))
    responses.add(responses.POST, THREAT, json=unifi_page([]))
    rec = make().fetch(None).entries[0].record
    assert rec["_msg"].startswith("Blocked by Firewall | ") and "src_client=Thermostat" in rec["_msg"]
    assert rec["message"] is None


@responses.activate
def test_redacted_parameters_do_not_leak_through_the_sentence():
    login()
    ev = unifi_event(1, key="TRAFFIC_ROUTING_STARTED", params={
        "CLIENT": {"name": "Phone"}, "TRIGGER": {"name": "Private route"}})
    ev["message_raw"] = "{CLIENT} started {TRIGGER}."
    responses.add(responses.POST, ALL, json=unifi_page([ev]))
    responses.add(responses.POST, THREAT, json=unifi_page([]))
    rec = make(UNIFI_REDACT="TRAFFIC_ROUTING_STARTED:TRIGGER").fetch(None).entries[0].record
    assert rec["_msg"] == "Phone started {TRIGGER}." and "Private route" not in json.dumps(rec)
