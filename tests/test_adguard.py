import ipaddress

import pytest
import responses

from netlog_collector.adguard import BLOCK_REASONS, REDACTED, AdGuardSource
from netlog_collector.entry import SourceError, parse_rfc3339
from tests.conftest import add_single_page, agh_entry, agh_page

URL = "http://adguard.test:3000/control/querylog"


def net(*cidrs):
    return tuple(ipaddress.ip_network(c) for c in cidrs)


@responses.activate
def test_maps_fields_and_uses_basic_auth(inst):
    responses.add(responses.GET, URL, json=agh_page([agh_entry(rule="||example.com^", reason="FilteredBlackList")]))
    res = AdGuardSource(inst).fetch(None)
    req = responses.calls[0].request
    assert req.headers["Authorization"].startswith("Basic ")
    rec = res.entries[0].record
    assert rec["domain"] == "example.com" and rec["client"] == "10.0.0.5" and rec["client_name"] == "laptop"
    assert rec["blocked"] is True and rec["rule"] == "||example.com^" and rec["filter_list_id"] == 7
    assert rec["elapsed_ms"] == 12.5 and rec["answer"] == "93.184.216.34"
    assert rec["source"] == "adguard" and rec["instance"] == "primary"
    assert rec["_time"] == "2026-01-02T03:04:05.123Z"
    assert "BLOCKED (FilteredBlackList)" in rec["_msg"] and "laptop" in rec["_msg"]


@responses.activate
@pytest.mark.parametrize("reason,blocked", [
    ("FilteredBlackList", True), ("FilteredSafeBrowsing", True), ("FilteredParental", True),
    ("FilteredInvalid", True), ("FilteredBlockedService", True),
    ("FilteredSafeSearch", False), ("Rewrite", False), ("RewriteRule", False),
    ("NotFilteredNotFound", False), ("NotFilteredWhiteList", False), (None, False),
])
def test_blocked_mapping(inst, reason, blocked):
    responses.add(responses.GET, URL, json=agh_page([agh_entry(reason=reason)]))
    assert AdGuardSource(inst).fetch(None).entries[0].record["blocked"] is blocked
    assert (reason in BLOCK_REASONS) is blocked


@responses.activate
def test_pages_backwards_until_the_log_is_exhausted(inst):
    import json
    page1 = [agh_entry(time=f"2026-01-02T03:00:{sec:02d}Z", domain=f"a{sec}.test.") for sec in (50, 40)]
    page2 = [agh_entry(time=f"2026-01-02T02:00:{sec:02d}Z", domain=f"b{sec}.test.") for sec in (30, 20)]
    asked = []

    def cb(request):
        older = request.params.get("older_than")
        asked.append(older)
        body = {None: agh_page(page1), "2026-01-02T03:00:40Z": agh_page(page2)}.get(older, {"data": [], "oldest": ""})
        return 200, {}, json.dumps(body)

    responses.add_callback(responses.GET, URL, callback=cb)
    res = AdGuardSource(inst).fetch(None)
    assert asked == [None, "2026-01-02T03:00:40Z", "2026-01-02T02:00:20Z"]
    assert len(res.entries) == 4 and res.newest_ms == parse_rfc3339("2026-01-02T03:00:50Z")


@responses.activate
def test_stops_at_saved_position_with_overlap(inst):
    entries = [agh_entry(time="2026-01-02T03:00:50Z", domain="new.test."),
               agh_entry(time="2026-01-02T03:00:10Z", domain="old.test.")]
    responses.add(responses.GET, URL, json=agh_page(entries))
    pos = parse_rfc3339("2026-01-02T03:00:30Z")
    res = AdGuardSource(inst, overlap_ms=10_000).fetch(pos)
    assert [e.record["domain"] for e in res.entries] == ["new.test"]
    assert len(responses.calls) == 1          # reached the saved position: no further page


@responses.activate
def test_respects_max_pages(inst):
    n = {"i": 0}

    def cb(request):
        import json
        n["i"] += 1
        return 200, {}, json.dumps(agh_page([agh_entry(time=f"2026-01-02T03:00:{60 - n['i']:02d}Z")]))

    responses.add_callback(responses.GET, URL, callback=cb)
    AdGuardSource(inst, max_pages=3).fetch(None)
    assert len(responses.calls) == 3


@responses.activate
def test_empty_log(inst):
    responses.add(responses.GET, URL, json={"data": [], "oldest": ""})
    res = AdGuardSource(inst).fetch(None)
    assert res.entries == [] and res.newest_ms is None


@responses.activate
def test_redaction_and_exclusion(inst):
    entries = [agh_entry(client="10.0.0.5", domain="secret.test.", rule="||secret.test^"),
               agh_entry(client="10.0.9.9", domain="skipped.test.", time="2026-01-02T03:04:06Z"),
               agh_entry(client="10.0.7.7", domain="plain.test.", time="2026-01-02T03:04:07Z")]
    add_single_page(responses, URL, entries)
    src = AdGuardSource(inst, redact_for=net("10.0.0.0/24"), exclude=net("10.0.9.0/24"))
    res = src.fetch(None)
    by = {e.record["client"]: e.record for e in res.entries}
    assert set(by) == {"10.0.0.5", "10.0.7.7"}
    assert by["10.0.0.5"]["domain"] == REDACTED and by["10.0.0.5"]["answer"] == REDACTED
    assert by["10.0.0.5"]["rule"] == REDACTED and "secret" not in by["10.0.0.5"]["_msg"]
    assert by["10.0.7.7"]["domain"] == "plain.test"
    assert res.drops == {"excluded": 1}
    assert res.newest_ms == parse_rfc3339("2026-01-02T03:04:07Z")     # excluded entries still move the position


@responses.activate
def test_entry_id_is_stable_and_uses_unredacted_values(inst):
    responses.add(responses.GET, URL, json=agh_page([agh_entry()]))
    a = AdGuardSource(inst).fetch(None).entries[0].id
    b = AdGuardSource(inst, redact_for=net("10.0.0.0/24")).fetch(None).entries[0].id
    assert a == b and len(a) == 40


@responses.activate
def test_bad_entries_are_dropped_not_fatal(inst):
    add_single_page(responses, URL, [{"client": "x"}, agh_entry()])
    res = AdGuardSource(inst).fetch(None)
    assert len(res.entries) == 1 and res.drops == {"bad_entry": 1}


@responses.activate
@pytest.mark.parametrize("status", [401, 500])
def test_http_errors_raise(inst, status):
    responses.add(responses.GET, URL, status=status)
    with pytest.raises(SourceError, match=str(status)):
        AdGuardSource(inst).fetch(None)


@responses.activate
def test_non_json_raises(inst):
    responses.add(responses.GET, URL, body="<html>", status=200)
    with pytest.raises(SourceError, match="JSON"):
        AdGuardSource(inst).fetch(None)


@responses.activate
def test_error_message_does_not_leak_password(inst):
    responses.add(responses.GET, URL, status=401)
    with pytest.raises(SourceError) as exc:
        AdGuardSource(inst).fetch(None)
    assert "s3cret" not in str(exc.value)
