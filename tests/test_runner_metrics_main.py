import threading

import pytest

from netlog_collector import __main__ as entry
from netlog_collector.entry import Entry, FetchResult, SourceError
from netlog_collector.metrics import Metrics, serve
from netlog_collector.runner import MAX_BACKOFF, Runner
from netlog_collector.state import State
from tests.conftest import FakeSink, FakeStop


class FakeSource:
    source, instance = "fake", "one"

    def __init__(self, results):
        self.results, self.positions = list(results), []

    def fetch(self, position):
        self.positions.append(position)
        r = self.results.pop(0)
        if isinstance(r, Exception):
            raise r
        return r


def entries(*pairs):
    return [Entry(i, ts, {"_time": "t", "_msg": i}) for i, ts in pairs]


def runner(tmp_path, source, sink, interval=60, stop=None):
    return Runner(source, State(str(tmp_path / "s.json")), sink, Metrics(), interval, stop or threading.Event())


def test_dedups_across_overlapping_polls(tmp_path):
    src = FakeSource([FetchResult(entries(("a", 1), ("b", 2)), 2),
                      FetchResult(entries(("b", 2), ("c", 3)), 3)])
    sink = FakeSink()
    r = runner(tmp_path, src, sink)
    assert r.poll_once() == 2 and r.poll_once() == 1
    assert [x["_msg"] for x in sink.records] == ["a", "b", "c"]
    assert src.positions == [None, 2] and r.state.position == 3


def test_failed_send_keeps_position_and_retries_everything(tmp_path):
    src = FakeSource([FetchResult(entries(("a", 1)), 1), FetchResult(entries(("a", 1)), 1)])
    sink = FakeSink(fail_on=1)
    r = runner(tmp_path, src, sink)
    from netlog_collector.sink import SinkError
    with pytest.raises(SinkError):
        r.poll_once()
    assert r.state.position is None and not r.state.has_seen("a")
    assert r.poll_once() == 1 and r.state.position == 1


def test_partial_batches_are_remembered_after_a_failure(tmp_path, monkeypatch):
    import netlog_collector.runner as rn
    monkeypatch.setattr(rn, "chunks", lambda items, size=1: [items[i:i + 1] for i in range(len(items))])
    src = FakeSource([FetchResult(entries(("a", 1), ("b", 2)), 2), FetchResult(entries(("a", 1), ("b", 2)), 2)])
    sink = FakeSink(fail_on=2)
    r = runner(tmp_path, src, sink)
    from netlog_collector.sink import SinkError
    with pytest.raises(SinkError):
        r.poll_once()
    assert r.state.has_seen("a") and not r.state.has_seen("b") and r.state.position is None
    assert r.poll_once() == 1
    assert [x["_msg"] for x in sink.records] == ["a", "b"]          # a was not sent twice


def test_position_advances_even_when_everything_is_dropped(tmp_path):
    res = FetchResult([], 99)
    res.drop("excluded")
    r = runner(tmp_path, FakeSource([res]), FakeSink())
    assert r.poll_once() == 0 and r.state.position == 99
    assert 'reason="excluded"' in r.metrics.render()


def test_state_survives_restart(tmp_path):
    r = runner(tmp_path, FakeSource([FetchResult(entries(("a", 1)), 1)]), FakeSink())
    r.poll_once()
    assert State(str(tmp_path / "s.json")).position == 1 and State(str(tmp_path / "s.json")).has_seen("a")


def test_records_are_sent_oldest_first(tmp_path):
    sink = FakeSink()
    runner(tmp_path, FakeSource([FetchResult(entries(("n", 9), ("o", 1)), 9)]), sink).poll_once()
    assert [x["_msg"] for x in sink.records] == ["o", "n"]


def test_run_loop_backs_off_and_recovers(tmp_path):
    src = FakeSource([SourceError("x")] * 12 + [FetchResult([], None)])
    stop = FakeStop(13)
    r = runner(tmp_path, src, FakeSink(), interval=60, stop=stop)
    r.run()
    assert stop.waits[:3] == [60, 120, 240] and max(stop.waits) == MAX_BACKOFF
    assert stop.waits[-1] == 60                                    # reset after the success
    assert 'netlog_poll_errors_total{instance="one",source="fake"} 12' in r.metrics.render()


def test_run_loop_survives_unexpected_errors(tmp_path):
    src = FakeSource([RuntimeError("bug"), FetchResult([], None)])
    stop = FakeStop(2)
    runner(tmp_path, src, FakeSink(), stop=stop).run()
    assert len(stop.waits) == 2


def test_metrics_health_and_render():
    t = {"now": 1000.0}
    m = Metrics(clock=lambda: t["now"])
    m.register("a", "one")
    assert m.healthy(180)
    t["now"] += 200
    assert not m.healthy(180)
    m.success("a", "one")
    assert m.healthy(180)
    m.inc("netlog_records_sent_total", {"source": "a", "instance": "one"}, 3)
    text = m.render()
    assert 'netlog_records_sent_total{instance="one",source="a"} 3' in text
    assert 'netlog_last_success_timestamp_seconds{source="a",instance="one"}' in text


def test_metrics_http_endpoints():
    import urllib.error
    import urllib.request
    m = Metrics()
    m.register("a", "one")
    server = serve(m, 0, max_age=180)
    port = server.server_address[1]
    try:
        assert urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz").status == 200
        assert b"netlog_up 1" in urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics").read()
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/nope")
        assert exc.value.code == 404
    finally:
        server.shutdown()


def test_main_exits_2_on_bad_config_and_when_nothing_is_enabled(monkeypatch, capsys):
    monkeypatch.setattr("os.environ", {"POLL_INTERVAL": "abc"})
    assert entry.main() == 2 and "whole number" in capsys.readouterr().err
    monkeypatch.setattr("os.environ", {})
    assert entry.main() == 2 and "nothing to do" in capsys.readouterr().err


def test_gauges_replace_the_previous_set_so_a_vanished_device_disappears(tmp_path):
    first = FetchResult(gauges=[("netlog_x_clients", {"ap": "A"}, 3), ("netlog_x_clients", {"ap": "B"}, 1)])
    second = FetchResult(gauges=[("netlog_x_clients", {"ap": "A"}, 4)])
    src = FakeSource([first, second])
    r = runner(tmp_path, src, FakeSink())
    r.poll_once()
    text = r.metrics.render()
    assert 'netlog_x_clients{ap="A"} 3' in text and 'netlog_x_clients{ap="B"} 1' in text
    assert "# TYPE netlog_x_clients gauge" in text
    r.poll_once()
    text = r.metrics.render()
    assert 'netlog_x_clients{ap="A"} 4' in text and 'ap="B"' not in text


def test_a_source_that_sets_no_gauges_leaves_the_last_ones_alone(tmp_path):
    src = FakeSource([FetchResult(gauges=[("netlog_x_clients", {"ap": "A"}, 3)]), FetchResult()])
    r = runner(tmp_path, src, FakeSink())
    r.poll_once()
    r.poll_once()
    assert 'netlog_x_clients{ap="A"} 3' in r.metrics.render()


def test_meraki_is_built_only_when_a_key_is_set():
    from netlog_collector.config import from_env
    assert [s.source for s in entry.build_sources(from_env({"MERAKI_API_KEY": "k"}))] == ["meraki"]
    assert entry.build_sources(from_env({})) == []
