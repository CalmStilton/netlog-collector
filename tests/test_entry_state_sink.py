import json
import os

import pytest
import requests
import responses

from netlog_collector.entry import iso_from_ms, parse_rfc3339
from netlog_collector.sink import BATCH, SinkError, VLogsSink, chunks
from netlog_collector.state import State


@pytest.mark.parametrize("text,ms", [
    ("1970-01-01T00:00:01Z", 1000),
    ("1970-01-01T00:00:01.5Z", 1500),
    ("1970-01-01T00:00:01.123456789Z", 1123),
    ("1970-01-01T01:00:01+01:00", 1000),
    ("1970-01-01T00:00:01", 1000),
])
def test_parse_rfc3339(text, ms):
    assert parse_rfc3339(text) == ms


def test_parse_rfc3339_rejects_garbage():
    with pytest.raises(ValueError):
        parse_rfc3339("yesterday")


def test_iso_from_ms_round_trip():
    assert iso_from_ms(1123) == "1970-01-01T00:00:01.123Z"
    assert parse_rfc3339(iso_from_ms(1_767_000_000_123)) == 1_767_000_000_123


def test_state_round_trip_and_atomic(tmp_path):
    p = tmp_path / "s" / "x.json"
    s = State(str(p))
    s.position = 42
    s.add_seen(["a", "b"])
    s.save()
    assert not os.path.exists(str(p) + ".tmp")
    s2 = State(str(p))
    assert s2.position == 42 and s2.has_seen("a") and s2.has_seen("b") and not s2.has_seen("c")


def test_state_bounds_seen(tmp_path):
    s = State(str(tmp_path / "x.json"), max_seen=3)
    s.add_seen(["1", "2", "3", "4"])
    assert not s.has_seen("1") and s.has_seen("4")


@pytest.mark.parametrize("content", ["{not json", "[]", '{"position": "x", "seen": []}', '{"position": 1}'])
def test_state_recovers_from_corruption(tmp_path, content):
    p = tmp_path / "x.json"
    p.write_text(content)
    s = State(str(p))
    assert s.position is None and not s.has_seen("a")


def test_chunks():
    assert [len(c) for c in chunks(list(range(2500)))] == [BATCH, BATCH, 500]


@responses.activate
def test_sink_posts_json_lines():
    responses.add(responses.POST, "http://vl.test:9428/insert/jsonline", status=200)
    VLogsSink("http://vl.test:9428/").send([{"_time": "t", "_msg": "héllo"}, {"_time": "u", "_msg": "b"}])
    req = responses.calls[0].request
    assert "_stream_fields=source,instance" in req.url and "_time_field=_time" in req.url
    assert req.headers["Content-Type"] == "application/stream+json"
    lines = req.body.decode().split("\n")
    assert [json.loads(x)["_msg"] for x in lines] == ["héllo", "b"]


@responses.activate
@pytest.mark.parametrize("status", [204])
def test_sink_accepts_204(status):
    responses.add(responses.POST, "http://vl.test/insert/jsonline", status=status)
    VLogsSink("http://vl.test").send([{"_time": "t", "_msg": "m"}])


@responses.activate
def test_sink_error_status_raises():
    responses.add(responses.POST, "http://vl.test/insert/jsonline", status=500)
    with pytest.raises(SinkError, match="500"):
        VLogsSink("http://vl.test").send([{"_time": "t", "_msg": "m"}])


@responses.activate
def test_sink_unreachable_raises():
    responses.add(responses.POST, "http://vl.test/insert/jsonline", body=requests.ConnectionError("x"))
    with pytest.raises(SinkError, match="unreachable"):
        VLogsSink("http://vl.test").send([{"_time": "t", "_msg": "m"}])


def test_sink_empty_batch_is_a_no_op():
    VLogsSink("http://nowhere.invalid").send([])
