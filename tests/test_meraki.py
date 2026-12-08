import pytest
import responses

from netlog_collector.config import ConfigError, from_env
from netlog_collector.entry import SourceError
from netlog_collector.meraki import MerakiSource
from netlog_collector.metrics import Metrics
from tests.conftest import meraki_ap, meraki_client, meraki_signal

NOW = 1_767_100_000.0
BASE = "https://api.meraki.test/api/v1"
KEY = "key-secret-0123456789"


def make(**extra):
    env = {"MERAKI_API_KEY": KEY, "MERAKI_BASE_URL": BASE, **extra}
    return MerakiSource(from_env(env), now=lambda: NOW)


def serve(rsps, aps, clients_by_net, org="4242", signal=()):
    rsps.get(f"{BASE}/organizations", json=[{"id": org, "name": "Home"}])
    rsps.get(f"{BASE}/organizations/{org}/networks", json=[{"id": "N_100", "name": "Home Wi-Fi"}])
    rsps.get(f"{BASE}/organizations/{org}/wireless/devices/signalQuality/byClient", json=list(signal))
    rsps.get(f"{BASE}/organizations/{org}/devices/availabilities", json=aps)
    for net, rows in clients_by_net.items():
        rsps.get(f"{BASE}/networks/{net}/clients", json=rows)


@responses.activate
def test_a_snapshot_has_one_record_per_ap_and_per_wifi_client():
    serve(responses, [meraki_ap(), meraki_ap("Q2BB-0002-BBBB", "Lounge AP")],
          {"N_100": [meraki_client(), meraki_client("AA:BB:CC:00:00:02", "TV", ap_serial="Q2BB-0002-BBBB", ap_name="Lounge AP")]})
    res = make().fetch(None)
    by_feed = {}
    for e in res.entries:
        by_feed.setdefault(e.record["feed"], []).append(e.record)
    aps = {r["ap_name"]: r for r in by_feed["ap"]}
    assert aps["Hall AP"]["clients"] == 1 and aps["Lounge AP"]["clients"] == 1
    assert aps["Hall AP"]["ap_status"] == "online" and aps["Hall AP"]["ap_up"] == "yes"
    c = {r["client"]: r for r in by_feed["client"]}["Pixel phone"]
    assert (c["ssid"], c["ap_name"], c["vlan"], c["client_mac"]) == ("Family", "Hall AP", "10", "aa:bb:cc:00:00:01")
    assert c["sent_kb"] == 12 and c["recv_kb"] == 340 and c["_msg"] == "Pixel phone on Family via Hall AP"
    assert all(e.record["source"] == "meraki" and e.record["instance"] == "dashboard" for e in res.entries)
    assert res.entries[0].record["_time"] == "2025-12-30T13:06:40.000Z"
    assert res.newest_ms == 1_767_100_000_000


@responses.activate
def test_wired_offline_and_ssidless_clients_are_left_out_and_an_unknown_ap_keeps_its_own_name():
    serve(responses, [meraki_ap()], {"N_100": [
        meraki_client("AA:BB:CC:00:00:01"),
        meraki_client("AA:BB:CC:00:00:02", connection="Wired"),
        meraki_client("AA:BB:CC:00:00:03", status="Offline"),
        meraki_client("AA:BB:CC:00:00:04", ssid=""),
        meraki_client("AA:BB:CC:00:00:05", ap_serial="Q2ZZ-9999-ZZZZ", ap_name="Garage AP")]})
    res = make().fetch(None)
    clients = [e.record for e in res.entries if e.record["feed"] == "client"]
    assert sorted(c["client_mac"][-2:] for c in clients) == ["01", "05"]
    assert [c["ap_name"] for c in clients if c["client_mac"].endswith("05")] == ["Garage AP"]
    ap = [e.record for e in res.entries if e.record["feed"] == "ap"][0]
    assert ap["clients"] == 1                      # the client on an AP we do not list is not counted against Hall AP


@responses.activate
def test_gauges_count_clients_per_ap_and_ssid_and_show_whether_each_ap_is_up():
    serve(responses, [meraki_ap(), meraki_ap("Q2BB-0002-BBBB", "Lounge AP", status="offline")],
          {"N_100": [meraki_client(), meraki_client("AA:BB:CC:00:00:02", ssid="Guest")]})
    g = {(n, tuple(sorted(l.items()))): v for n, l, v in make().fetch(None).gauges}
    hall = (("ap_name", "Hall AP"), ("ap_serial", "Q2AA-0001-AAAA"))
    lounge = (("ap_name", "Lounge AP"), ("ap_serial", "Q2BB-0002-BBBB"))
    assert g[("netlog_meraki_ap_clients", hall)] == 2 and g[("netlog_meraki_ap_clients", lounge)] == 0
    assert g[("netlog_meraki_ap_up", hall)] == 1 and g[("netlog_meraki_ap_up", lounge)] == 0
    assert g[("netlog_meraki_ssid_clients", (("ssid", "Family"),))] == 1
    assert g[("netlog_meraki_ssid_clients", (("ssid", "Guest"),))] == 1


@responses.activate
def test_an_alerting_ap_still_counts_as_up_and_dormant_does_not():
    serve(responses, [meraki_ap(status="alerting"), meraki_ap("Q2BB-0002-BBBB", "Lounge AP", status="dormant")], {"N_100": []})
    up = {l["ap_name"]: v for n, l, v in make().fetch(None).gauges if n == "netlog_meraki_ap_up"}
    assert up == {"Hall AP": 1, "Lounge AP": 0}


@responses.activate
def test_two_polls_make_distinct_records_so_dedup_keeps_both():
    serve(responses, [meraki_ap()], {"N_100": [meraki_client()]})
    clock = {"t": NOW}
    src = MerakiSource(from_env({"MERAKI_API_KEY": KEY, "MERAKI_BASE_URL": BASE}), now=lambda: clock["t"])
    first = {e.id for e in src.fetch(None).entries}
    clock["t"] += 300
    assert first.isdisjoint({e.id for e in src.fetch(None).entries})


@responses.activate
def test_the_single_organisation_is_found_and_several_need_an_id():
    responses.get(f"{BASE}/organizations", json=[{"id": "1", "name": "A"}, {"id": "2", "name": "B"}])
    with pytest.raises(SourceError, match="MERAKI_ORG_ID"):
        make().fetch(None)


@responses.activate
def test_a_configured_org_id_skips_the_organisation_lookup():
    responses.get(f"{BASE}/organizations/777/networks", json=[])
    responses.get(f"{BASE}/organizations/777/wireless/devices/signalQuality/byClient", json=[])
    responses.get(f"{BASE}/organizations/777/devices/availabilities", json=[])
    make(MERAKI_ORG_ID="777").fetch(None)
    assert f"{BASE}/organizations" not in [c.request.url for c in responses.calls]


@responses.activate
def test_the_network_name_comes_from_the_networks_list_and_is_read_only_once():
    serve(responses, [{**meraki_ap(), "network": {"id": "N_100"}}], {"N_100": []})        # the real reply has only the id
    src = make()
    assert [e.record["network"] for e in src.fetch(None).entries if e.record["feed"] == "ap"] == ["Home Wi-Fi"]
    src.fetch(None)
    assert [c.request.url.split("?")[0] for c in responses.calls].count(f"{BASE}/organizations/4242/networks") == 1


@responses.activate
def test_only_wireless_aps_are_asked_for_and_only_online_clients():
    serve(responses, [meraki_ap()], {"N_100": []})
    make().fetch(None)
    urls = [c.request.url for c in responses.calls]
    assert any("productTypes%5B%5D=wireless" in u for u in urls)
    assert any("statuses%5B%5D=Online" in u and "timespan=600" in u for u in urls)


@responses.activate
def test_the_key_goes_in_a_bearer_header_and_never_in_a_url_or_record():
    serve(responses, [meraki_ap()], {"N_100": [meraki_client()]})
    res = make().fetch(None)
    assert all(c.request.headers["Authorization"] == f"Bearer {KEY}" and KEY not in c.request.url for c in responses.calls)
    assert KEY not in str([e.record for e in res.entries])


@responses.activate
def test_a_redirect_to_the_organisations_shard_keeps_the_key_and_the_query():
    shard = "https://n42.meraki.test/api/v1"
    responses.get(f"{BASE}/organizations", status=302, headers={"Location": f"{shard}/organizations"})
    responses.get(f"{shard}/organizations", json=[{"id": "4242"}])
    responses.get(f"{BASE}/organizations/4242/networks", json=[])
    responses.get(f"{BASE}/organizations/4242/wireless/devices/signalQuality/byClient", json=[])
    responses.get(f"{BASE}/organizations/4242/devices/availabilities", status=302,
                  headers={"Location": f"{shard}/organizations/4242/devices/availabilities"})
    responses.get(f"{shard}/organizations/4242/devices/availabilities", json=[meraki_ap()])
    responses.get(f"{BASE}/networks/N_100/clients", status=302, headers={"Location": f"{shard}/networks/N_100/clients"})
    responses.get(f"{shard}/networks/N_100/clients", json=[meraki_client()])
    res = make().fetch(None)
    assert len([e for e in res.entries if e.record["feed"] == "client"]) == 1
    hops = [c for c in responses.calls if "n42.meraki.test" in c.request.url]
    assert hops and all(c.request.headers["Authorization"] == f"Bearer {KEY}" for c in hops)
    assert any("statuses%5B%5D=Online" in c.request.url for c in hops)        # the query survived the redirect


@responses.activate
def test_a_redirect_to_another_domain_is_refused_and_the_key_is_not_sent():
    responses.get(f"{BASE}/organizations", status=302, headers={"Location": "https://evil.example/organizations"})
    responses.get("https://evil.example/organizations", json=[{"id": "1"}])
    with pytest.raises(SourceError, match="another domain"):
        make().fetch(None)
    assert not any("evil.example" in c.request.url for c in responses.calls)


@responses.activate
def test_a_redirect_to_plain_http_is_refused():
    responses.get(f"{BASE}/organizations", status=302, headers={"Location": "http://n42.meraki.test/organizations"})
    with pytest.raises(SourceError, match="another domain"):
        make().fetch(None)


@responses.activate
def test_a_redirect_loop_stops():
    responses.get(f"{BASE}/organizations", status=302, headers={"Location": f"{BASE}/organizations"})
    with pytest.raises(SourceError, match="too many times"):
        make().fetch(None)


@responses.activate
def test_pages_are_followed_through_the_link_header():
    rsps = responses
    rsps.get(f"{BASE}/organizations", json=[{"id": "4242"}])
    rsps.get(f"{BASE}/organizations/4242/networks", json=[])
    rsps.get(f"{BASE}/organizations/4242/wireless/devices/signalQuality/byClient", json=[])
    rsps.get(f"{BASE}/organizations/4242/devices/availabilities", json=[meraki_ap()])
    rsps.get(f"{BASE}/networks/N_100/clients", json=[meraki_client("AA:BB:CC:00:00:01")],
             headers={"Link": f'<{BASE}/networks/N_100/clients?startingAfter=k01>; rel=next'},
             match=[responses.matchers.query_param_matcher({"timespan": "600", "perPage": "1000", "statuses[]": "Online"})])
    rsps.get(f"{BASE}/networks/N_100/clients", json=[meraki_client("AA:BB:CC:00:00:02")],
             match=[responses.matchers.query_param_matcher({"startingAfter": "k01"})])
    res = make().fetch(None)
    assert len([e for e in res.entries if e.record["feed"] == "client"]) == 2


@pytest.mark.parametrize("status,words", [(401, "rejected the API key"), (403, "refused access"),
                                          (429, "rate limit"), (500, "HTTP 500")])
@responses.activate
def test_error_statuses_give_a_clear_message_without_the_key(status, words):
    responses.get(f"{BASE}/organizations", status=status, json={"errors": [KEY]})
    with pytest.raises(SourceError, match=words) as err:
        make().fetch(None)
    assert KEY not in str(err.value)


@responses.activate
def test_a_reply_that_is_not_a_list_is_reported_as_a_changed_shape():
    responses.get(f"{BASE}/organizations", json={"message": "hi"})
    with pytest.raises(SourceError, match="not a list"):
        make().fetch(None)


@responses.activate
def test_a_network_failure_is_a_source_error_not_a_crash():
    import requests
    responses.get(f"{BASE}/organizations", body=requests.ConnectionError("down"))
    with pytest.raises(SourceError, match="ConnectionError"):
        make().fetch(None)


@responses.activate
def test_malformed_rows_are_dropped_and_counted_not_fatal():
    serve(responses, [meraki_ap(), {"name": "no serial"}, "junk"], {"N_100": [meraki_client(), {"ssid": "x"}, 5]})
    res = make().fetch(None)
    assert res.drops == {"malformed_device": 2, "malformed_client": 2}
    assert len(res.entries) == 2


# --- config -------------------------------------------------------------------------------------------------------
def test_the_key_turns_the_source_on_and_stays_out_of_the_repr():
    cfg = from_env({"MERAKI_API_KEY": KEY})
    assert cfg.meraki_api_key == KEY and KEY not in repr(cfg)
    assert (cfg.meraki_base_url, cfg.meraki_poll_interval, cfg.meraki_org_id) == (
        "https://api.meraki.com/api/v1", 300, "")


def test_no_key_means_the_source_is_off_and_nothing_is_validated():
    assert from_env({"MERAKI_ORG_ID": "not-a-number"}).meraki_api_key == ""


@pytest.mark.parametrize("extra", [{"MERAKI_ORG_ID": "12ab"}, {"MERAKI_BASE_URL": "http://api.meraki.com/api/v1"},
                                   {"MERAKI_POLL_INTERVAL": "30"}, {"MERAKI_POLL_INTERVAL": "soon"}])
def test_bad_meraki_settings_are_start_up_errors(extra):
    with pytest.raises(ConfigError):
        from_env({"MERAKI_API_KEY": KEY, **extra})


def test_the_source_polls_at_its_own_slower_interval():
    assert MerakiSource(from_env({"MERAKI_API_KEY": KEY, "MERAKI_POLL_INTERVAL": "600"})).interval == 600


# --- signal quality -----------------------------------------------------------------------------------------------
@responses.activate
def test_signal_is_joined_to_clients_by_mac_and_averaged_per_ap():
    serve(responses, [meraki_ap(), meraki_ap("Q2BB-0002-BBBB", "Lounge AP")],
          {"N_100": [meraki_client("AA:BB:CC:00:00:01"), meraki_client("AA:BB:CC:00:00:02"),
                     meraki_client("AA:BB:CC:00:00:03", ap_serial="Q2BB-0002-BBBB", ap_name="Lounge AP")]},
          signal=[meraki_signal("aa:bb:cc:00:00:01", -50, 40),            # the lookup is case-insensitive
                  meraki_signal("AA:BB:CC:00:00:02", -70, 20),
                  meraki_signal("AA:BB:CC:00:00:03", -80, 10)])
    res = make().fetch(None)
    clients = {e.record["client_mac"][-2:]: e.record for e in res.entries if e.record["feed"] == "client"}
    assert (clients["01"]["rssi"], clients["01"]["snr"]) == (-50, 40)
    aps = {e.record["ap_name"]: e.record for e in res.entries if e.record["feed"] == "ap"}
    assert (aps["Hall AP"]["snr_avg"], aps["Hall AP"]["rssi_avg"]) == (30.0, -60.0)
    assert aps["Lounge AP"]["snr_avg"] == 10.0
    g = {(n, l["ap_name"]): v for n, l, v in res.gauges if n in ("netlog_meraki_ap_snr_db", "netlog_meraki_ap_rssi_dbm")}
    assert g[("netlog_meraki_ap_snr_db", "Hall AP")] == 30 and g[("netlog_meraki_ap_rssi_dbm", "Lounge AP")] == -80
    assert res.drops == {}


@responses.activate
def test_a_client_without_a_reading_has_no_signal_fields_and_is_not_counted_as_malformed():
    serve(responses, [meraki_ap()], {"N_100": [meraki_client("AA:BB:CC:00:00:01"), meraki_client("AA:BB:CC:00:00:02")]},
          signal=[meraki_signal("AA:BB:CC:00:00:01", -60, 30),
                  {"client": {"mac": "AA:BB:CC:00:00:02"}, "rssi": None, "snr": None}])
    res = make().fetch(None)
    two = [e.record for e in res.entries if e.record["feed"] == "client" and e.record["client_mac"].endswith("02")][0]
    assert "snr" not in two and "rssi" not in two
    assert res.drops == {}
    ap = [e.record for e in res.entries if e.record["feed"] == "ap"][0]
    assert ap["snr_avg"] == 30.0                       # averaged over the one reading, not diluted by the empty one


@responses.activate
def test_an_ap_whose_clients_have_no_readings_has_no_signal_gauge():
    serve(responses, [meraki_ap()], {"N_100": [meraki_client()]})
    res = make().fetch(None)
    assert not [g for g in res.gauges if g[0] in ("netlog_meraki_ap_snr_db", "netlog_meraki_ap_rssi_dbm")]
    assert "snr_avg" not in [e.record for e in res.entries if e.record["feed"] == "ap"][0]


@responses.activate
def test_wrongly_typed_readings_are_dropped_and_counted():
    serve(responses, [meraki_ap()], {"N_100": [meraki_client()]},
          signal=[meraki_signal("AA:BB:CC:00:00:01", "loud", 30), {"client": {}, "rssi": -60, "snr": 30}, "junk",
                  meraki_signal("AA:BB:CC:00:00:09", True, 30)])
    res = make().fetch(None)
    assert res.drops == {"malformed_signal": 4}


@responses.activate
def test_the_beta_signal_endpoint_failing_does_not_fail_the_poll():
    responses.get(f"{BASE}/organizations", json=[{"id": "4242"}])
    responses.get(f"{BASE}/organizations/4242/networks", json=[])
    responses.get(f"{BASE}/organizations/4242/devices/availabilities", json=[meraki_ap()])
    responses.get(f"{BASE}/networks/N_100/clients", json=[meraki_client()])
    responses.get(f"{BASE}/organizations/4242/wireless/devices/signalQuality/byClient", status=404, json={"errors": ["x"]})
    res = make().fetch(None)
    assert res.drops == {"signal_unavailable": 1}
    assert len([e for e in res.entries if e.record["feed"] == "client"]) == 1
    assert "snr" not in [e.record for e in res.entries if e.record["feed"] == "client"][0]


@responses.activate
def test_the_signal_request_averages_over_twice_the_poll_interval_with_a_floor_of_ten_minutes():
    serve(responses, [meraki_ap()], {"N_100": []})
    make().fetch(None)
    call = [c.request.url for c in responses.calls if "signalQuality" in c.request.url][0]
    assert "timespan=600" in call and "perPage=1000" in call
