import json
import os

import pytest

from netlog_collector.caddy import CaddySource
from netlog_collector.config import ConfigError, from_env
from netlog_collector.entry import SourceError

# 2025-12-30T12:55:00Z, a whole minute; NOW is 12:56:10 so the bucket ending 12:56:00 is complete and 12:56 is not.
MIN = 1_767_099_300
NOW = MIN + 70.0
SUFFIX = "lan.example.test"


def line(ts, host="grafana." + SUFFIX, ip="192.0.2.10", status=200, size=500, **extra):
    rec = {"level": "info", "ts": ts, "logger": "http.log.access.log0", "msg": "handled request",
           "request": {"remote_ip": ip, "client_ip": ip, "proto": "HTTP/2.0", "method": "GET", "host": host},
           "bytes_read": 0, "duration": 0.01, "size": size, "status": status}
    rec.update(extra)
    return json.dumps(rec) + "\n"


@pytest.fixture
def log(tmp_path):
    return tmp_path / "access.log"


def make(log, now=NOW):
    cfg = from_env({"CADDY_ACCESS_LOG": str(log), "CADDY_DOMAIN": SUFFIX})
    return CaddySource(cfg, now=lambda: now)


def write(log, *lines, mode="a"):
    with open(log, mode) as fh:
        fh.write("".join(lines))


def test_requests_in_a_complete_minute_are_summed_per_host_client_and_status(log):
    write(log, line(MIN + 1, size=100), line(MIN + 20, size=250), line(MIN + 30, status=404, size=10),
          line(MIN + 31, host="wiki." + SUFFIX, ip="192.0.2.11", size=7))
    res = make(log).fetch(None)
    recs = {(e.record["service"], e.record["client_ip"], e.record["status"]): e.record for e in res.entries}
    assert len(recs) == 3
    a = recs[("grafana", "192.0.2.10", "200")]
    assert a["requests"] == 2 and a["bytes"] == 350 and a["source"] == "caddy" and a["status_class"] == "2xx"
    assert a["blocked"] == "no" and a["host"] == "grafana." + SUFFIX
    assert a["_time"] == "2025-12-30T12:55:00.000Z"
    assert a["_msg"] == "192.0.2.10 → grafana 200 ×2"
    assert recs[("grafana", "192.0.2.10", "404")]["status_class"] == "4xx"
    assert res.newest_ms == (MIN + 60) * 1000


def test_a_403_counts_as_blocked(log):
    write(log, line(MIN + 1, status=403))
    assert make(log).fetch(None).entries[0].record["blocked"] == "yes"


def test_the_minute_still_in_progress_is_left_for_later(log):
    write(log, line(MIN + 5), line(MIN + 65), line(MIN + 66))
    src = make(log)
    first = src.fetch(None)
    assert [e.record["requests"] for e in first.entries] == [1]
    # an hour later the second minute is complete and is read from where the first poll stopped
    src.now = lambda: MIN + 130.0
    second = src.fetch(first.newest_ms)
    assert [e.record["requests"] for e in second.entries] == [2]
    assert second.newest_ms == (MIN + 120) * 1000


def test_nothing_is_read_twice_across_polls(log):
    write(log, line(MIN + 5))
    src = make(log)
    src.fetch(None)
    src.now = lambda: MIN + 130.0
    res = src.fetch((MIN + 60) * 1000)
    assert res.entries == []


def test_a_restart_skips_lines_before_the_saved_position(log):
    write(log, line(MIN + 5), line(MIN + 65))
    res = make(log, now=MIN + 130.0).fetch((MIN + 60) * 1000)
    assert [e.record["requests"] for e in res.entries] == [1]
    assert res.entries[0].record["_time"] == "2025-12-30T12:56:00.000Z"


def test_a_partly_written_last_line_is_not_consumed(log):
    full = line(MIN + 5)
    write(log, full, line(MIN + 6)[:40])
    src = make(log)
    assert src.fetch(None).entries[0].record["requests"] == 1
    write(log, line(MIN + 6)[40:])
    src.now = lambda: MIN + 130.0
    res = src.fetch(None)             # position unchanged here; the finished line now counts
    assert res.entries[0].record["requests"] == 1


def test_rolled_files_are_read_and_a_new_file_starts_from_the_top(log, tmp_path):
    write(log, line(MIN + 5))
    src = make(log)
    src.fetch(None)
    os.rename(log, tmp_path / "access-2025-12-30T12-55-30.000-size.log")
    write(log, line(MIN + 65), mode="w")
    src.now = lambda: MIN + 130.0
    res = src.fetch((MIN + 60) * 1000)
    assert [e.record["_time"] for e in res.entries] == ["2025-12-30T12:56:00.000Z"]


def test_compressed_backups_are_ignored(log, tmp_path):
    (tmp_path / "access-2025-12-30T12-00-00.000-size.log.gz").write_bytes(b"\x1f\x8b not text")
    write(log, line(MIN + 5))
    assert len(make(log).fetch(None).entries) == 1


def test_malformed_and_incomplete_lines_are_counted_not_fatal(log):
    write(log, "not json\n", json.dumps({"ts": MIN + 3, "status": 200}) + "\n", line(MIN + 4))
    res = make(log).fetch(None)
    assert len(res.entries) == 1
    assert res.drops == {"malformed": 1, "incomplete": 1}


def test_a_missing_log_is_an_error_not_silence(tmp_path):
    with pytest.raises(SourceError, match="no access log"):
        make(tmp_path / "access.log").fetch(None)


def test_hosts_outside_the_domain_are_labelled_other_and_cleaned(log):
    write(log, line(MIN + 1, host="192.0.2.50"), line(MIN + 2, host=SUFFIX), line(MIN + 3, host="evil host\n" + "x" * 300))
    services = sorted(e.record["service"] for e in make(log).fetch(None).entries)
    assert services == ["(invalid)", "(other)", "(root)"]


def test_no_path_or_header_text_reaches_a_record(log):
    secret = "/api/webhook/SECRETVALUE?token=SECRETVALUE"
    rec = json.loads(line(MIN + 1))
    rec["request"]["uri"] = secret
    rec["request"]["headers"] = {"Authorization": ["Bearer SECRETVALUE"], "Cookie": ["SECRETVALUE"]}
    rec["resp_headers"] = {"Set-Cookie": ["SECRETVALUE"]}
    write(log, json.dumps(rec) + "\n")
    res = make(log).fetch(None)
    assert "SECRETVALUE" not in json.dumps([e.record for e in res.entries]) + json.dumps([e.id for e in res.entries])


def test_remote_ip_is_used_when_client_ip_is_absent(log):
    rec = json.loads(line(MIN + 1))
    del rec["request"]["client_ip"]
    write(log, json.dumps(rec) + "\n")
    assert make(log).fetch(None).entries[0].record["client_ip"] == "192.0.2.10"


def test_instance_names_the_source_without_the_domain(log):
    assert make(log).instance == "proxy"


def test_config_off_by_default_and_needs_a_domain():
    assert from_env({}).caddy_access_log == ""
    with pytest.raises(ConfigError, match="CADDY_DOMAIN"):
        from_env({"CADDY_ACCESS_LOG": "/x/access.log"})
    with pytest.raises(ConfigError, match="CADDY_DOMAIN"):
        from_env({"CADDY_ACCESS_LOG": "/x/access.log", "CADDY_DOMAIN": "not a domain"})
    cfg = from_env({"CADDY_ACCESS_LOG": "/x/access.log", "CADDY_DOMAIN": "Lan.Example.Test"})
    assert cfg.caddy_domain == "lan.example.test"
