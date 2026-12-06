import json

import pytest
import responses

from netlog_collector.cloudflare import CloudflareSource
from netlog_collector.config import from_env
from netlog_collector.entry import FetchResult
from tests.conftest import cf_group

NOW = 1_767_100_000.0


def make(**extra):
    env = {"CLOUDFLARE_ANALYTICS": "true", "CLOUDFLARE_API_TOKEN": "tok-secret", "CLOUDFLARE_ZONE": "example.test",
           **extra}
    return CloudflareSource(from_env(env), now=lambda: NOW)


def rows_to_records(*groups):
    result = FetchResult()
    make()._add_rows(list(groups), result)
    return result


def test_a_group_becomes_a_flat_record():
    res = rows_to_records(cf_group(count=3, size=1200))
    assert len(res.entries) == 1
    entry = res.entries[0]
    rec = entry.record
    assert (rec["source"], rec["instance"]) == ("cloudflare", "example.test")
    assert rec["_time"] == "2026-12-05T04:00:00.000Z" and entry.ts_ms == 1_796_443_200_000
    assert rec["host"] == "app.example.test" and rec["service"] == "app"
    assert rec["client_ip"] == "203.0.113.7" and rec["country"] == "GB"
    assert rec["status"] == 200 and rec["status_class"] == "2xx" and rec["blocked"] == "no"
    assert rec["requests"] == 3 and rec["bytes"] == 1200
    assert "probe" not in rec and "secret" not in rec and "security" not in rec
    assert rec["_msg"] == "GB 203.0.113.7 → app 200 ×3"


def test_a_403_and_a_cloudflare_firewall_block_are_both_marked_blocked():
    res = rows_to_records(cf_group(status=403), cf_group(status=200, security="firewallManaged", ip="203.0.113.8"))
    by_ip = {e.record["client_ip"]: e.record for e in res.entries}
    assert by_ip["203.0.113.7"]["blocked"] == "yes" and by_ip["203.0.113.7"]["status_class"] == "4xx"
    assert by_ip["203.0.113.8"]["blocked"] == "yes" and by_ip["203.0.113.8"]["security"] == "firewallManaged"


def test_the_bare_zone_host_is_called_root():
    res = rows_to_records(cf_group(host="example.test"))
    assert res.entries[0].record["service"] == "(root)"


def test_probe_paths_get_a_category_and_the_path_is_never_kept():
    secret_path = "/api/webhook/0123456789abcdef01/.env.email"
    res = rows_to_records(cf_group(path=secret_path, status=403))
    rec = res.entries[0].record
    assert rec["probe"] == "env-file" and rec["secret"] == "yes"
    assert "webhook" not in json.dumps(rec) and ".env" not in json.dumps(rec)
    assert rec["_msg"].endswith("probe=env-file")


def test_admin_probes_are_a_probe_but_not_secret():
    rec = rows_to_records(cf_group(path="/wp-login.php", status=404)).entries[0].record
    assert rec["probe"] == "admin-probe" and "secret" not in rec


def test_ordinary_paths_merge_into_one_record_with_summed_counts():
    res = rows_to_records(cf_group(path="/", count=2, size=100), cf_group(path="/login", count=5, size=900),
                          cf_group(path="/api/webhook/0123456789abcdef01", count=1, size=50))
    assert len(res.entries) == 1
    rec = res.entries[0].record
    assert rec["requests"] == 8 and rec["bytes"] == 1050


def test_probe_and_ordinary_requests_stay_separate_records():
    res = rows_to_records(cf_group(path="/"), cf_group(path="/dbdump.sql", status=403))
    assert sorted(e.record.get("probe", "none") for e in res.entries) == ["db-dump", "none"]


def test_ids_are_stable_and_distinct_per_group():
    a = rows_to_records(cf_group(ip="203.0.113.7"), cf_group(ip="203.0.113.8"))
    b = rows_to_records(cf_group(ip="203.0.113.8"), cf_group(ip="203.0.113.7"))
    assert len({e.id for e in a.entries}) == 2
    assert {e.id for e in a.entries} == {e.id for e in b.entries}


def test_ids_never_contain_path_text():
    res = rows_to_records(cf_group(path="/dbdump.sql", status=403))
    assert "dbdump" not in res.entries[0].id and "sql" not in res.entries[0].id


def test_a_row_with_no_bucket_time_is_dropped_and_counted():
    bad = cf_group()
    bad["dimensions"].pop("datetimeFiveMinutes")
    res = rows_to_records(bad, "junk", cf_group())
    assert len(res.entries) == 1 and res.drops == {"no_timestamp": 1, "bad_entry": 1}


def test_the_response_content_type_is_kept_on_the_record():
    rec = rows_to_records(cf_group(path="/config", content_type="html")).entries[0].record
    assert rec["content_type"] == "html"


def test_a_missing_or_blank_content_type_is_left_out():
    for blank in (None, "", "  "):
        rec = rows_to_records(cf_group(content_type=blank)).entries[0].record
        assert "content_type" not in rec


def test_the_same_probe_answered_with_different_content_types_stays_separate():
    res = rows_to_records(cf_group(path="/config", content_type="html", count=2),
                          cf_group(path="/config", content_type="json", count=1))
    assert sorted(e.record["content_type"] for e in res.entries) == ["html", "json"]
    assert len({e.id for e in res.entries}) == 2


def test_content_type_never_brings_the_path_into_the_record_or_id():
    res = rows_to_records(cf_group(path="/dbdump.sql", status=200, content_type="html"))
    assert "dbdump" not in json.dumps(res.entries[0].record) and "dbdump" not in res.entries[0].id


def test_the_query_asks_cloudflare_for_the_content_type():
    from netlog_collector.cloudflare import QUERY
    assert "edgeResponseContentTypeName" in QUERY


def test_missing_optional_dimensions_are_left_out_of_the_record():
    res = rows_to_records(cf_group(country=None, ip=None, status=None))
    rec = res.entries[0].record
    assert "country" not in rec and "client_ip" not in rec and "status" not in rec and "blocked" in rec
    assert rec["_msg"] == "?? unknown → app ?? ×3"


# --- fetching ---------------------------------------------------------------------------------------------
import requests as _requests  # noqa: E402

from netlog_collector.cloudflare import API, LIMIT  # noqa: E402
from netlog_collector.entry import SourceError  # noqa: E402
from tests.conftest import cf_reply  # noqa: E402

ZONES = f"{API}/zones"
GQL = f"{API}/graphql"
END = 1_767_099_300_000                       # 2025-12-30T12:55:00Z: (NOW - 10 min) rounded down to a five-minute boundary


def zone_ok():
    responses.add(responses.GET, ZONES, json={"success": True, "result": [{"id": "zone123", "name": "example.test"}]})


def graphql(*replies):
    """Serve the replies in order, one per GraphQL call; remember each request body."""
    calls, queue = [], list(replies)

    def cb(request):
        calls.append(json.loads(request.body))
        return 200, {}, json.dumps(queue.pop(0))

    responses.add_callback(responses.POST, GQL, callback=cb)
    return calls


@responses.activate
def test_first_fetch_reads_the_backfill_window_and_advances_the_position():
    zone_ok()
    calls = graphql(cf_reply([cf_group(bucket="2025-12-30T12:50:00Z")]))
    res = make(CLOUDFLARE_BACKFILL_HOURS="1").fetch(None)
    assert len(res.entries) == 1 and res.newest_ms == END
    variables = calls[0]["variables"]
    assert variables["zone"] == "zone123" and variables["limit"] == LIMIT
    assert variables["from"] == "2025-12-30T11:55:00Z" and variables["to"] == "2025-12-30T12:55:00Z"


@responses.activate
def test_the_token_is_sent_as_a_bearer_header_only():
    zone_ok()
    graphql(cf_reply([]))
    make(CLOUDFLARE_BACKFILL_HOURS="1").fetch(None)
    for call in responses.calls:
        assert call.request.headers["Authorization"] == "Bearer tok-secret"
        body = call.request.body or b""
        body = body.decode() if isinstance(body, bytes) else body
        assert "tok-secret" not in call.request.url and "tok-secret" not in body


@responses.activate
def test_a_quiet_period_still_moves_the_position_forward():
    zone_ok()
    graphql(cf_reply([]))
    res = make(CLOUDFLARE_BACKFILL_HOURS="1").fetch(None)
    assert res.entries == [] and res.newest_ms == END


@responses.activate
def test_nothing_is_requested_until_a_new_bucket_has_settled():
    res = make().fetch(END)                   # no mocks registered: any HTTP call would raise
    assert res.entries == [] and res.newest_ms is None and len(responses.calls) == 0


@responses.activate
def test_later_fetches_start_at_the_saved_position():
    zone_ok()
    calls = graphql(cf_reply([]))
    res = make().fetch(END - 600_000)
    assert res.newest_ms == END
    assert calls[0]["variables"]["from"] == "2025-12-30T12:45:00Z"
    assert calls[0]["variables"]["to"] == "2025-12-30T12:55:00Z"


@responses.activate
def test_long_gaps_are_read_in_one_hour_windows():
    zone_ok()
    calls = graphql(cf_reply([]), cf_reply([]), cf_reply([]))
    make(CLOUDFLARE_BACKFILL_HOURS="3").fetch(None)
    assert [(c["variables"]["from"], c["variables"]["to"]) for c in calls] == [
        ("2025-12-30T09:55:00Z", "2025-12-30T10:55:00Z"),
        ("2025-12-30T10:55:00Z", "2025-12-30T11:55:00Z"),
        ("2025-12-30T11:55:00Z", "2025-12-30T12:55:00Z")]


@responses.activate
def test_a_full_window_is_counted_as_overflow():
    zone_ok()
    graphql(cf_reply([cf_group(ip=f"203.0.113.{i % 250}", status=200 + i // 250) for i in range(LIMIT)]))
    res = make(CLOUDFLARE_BACKFILL_HOURS="1").fetch(None)
    assert res.drops.get("window_overflow") == 1


@responses.activate
def test_a_rejected_token_raises_without_leaking_it():
    responses.add(responses.GET, ZONES, status=401, json={"success": False})
    with pytest.raises(SourceError) as err:
        make().fetch(None)
    assert "HTTP 401" in str(err.value) and "tok-secret" not in str(err.value)


@responses.activate
def test_an_unknown_zone_raises():
    responses.add(responses.GET, ZONES, json={"success": True, "result": []})
    with pytest.raises(SourceError, match="example.test"):
        make().fetch(None)


@responses.activate
def test_graphql_errors_raise():
    zone_ok()
    graphql({"data": None, "errors": [{"message": "not authorized to read this zone"}]})
    with pytest.raises(SourceError, match="not authorized"):
        make(CLOUDFLARE_BACKFILL_HOURS="1").fetch(None)


@responses.activate
def test_an_empty_zone_list_in_the_reply_raises():
    zone_ok()
    graphql({"data": {"viewer": {"zones": []}}, "errors": None})
    with pytest.raises(SourceError, match="expected shape"):
        make(CLOUDFLARE_BACKFILL_HOURS="1").fetch(None)


@responses.activate
def test_a_network_failure_raises_a_source_error():
    responses.add(responses.GET, ZONES, body=_requests.ConnectionError("boom"))
    with pytest.raises(SourceError, match="ConnectionError"):
        make().fetch(None)


@responses.activate
def test_the_zone_id_is_looked_up_once():
    zone_ok()
    graphql(cf_reply([]), cf_reply([]))
    make(CLOUDFLARE_BACKFILL_HOURS="2").fetch(None)
    assert len([c for c in responses.calls if c.request.url.startswith(ZONES)]) == 1


def test_build_sources_adds_cloudflare_only_when_switched_on():
    from netlog_collector.__main__ import build_sources
    off = build_sources(from_env({"UNIFI_URL": "https://gw.test", "UNIFI_USER": "u", "UNIFI_PASS": "p"}))
    on = build_sources(from_env({"CLOUDFLARE_ANALYTICS": "true", "CLOUDFLARE_API_TOKEN": "t", "CLOUDFLARE_ZONE": "example.test"}))
    assert "cloudflare" not in [s.source for s in off]
    assert [(s.source, s.instance) for s in on] == [("cloudflare", "example.test")]
