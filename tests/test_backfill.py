"""tools/backfill_adguard.py against fake AdGuard and VictoriaLogs servers."""
import json
import os
import subprocess
import sys
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from tests.conftest import agh_entry

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NOW = datetime.now(timezone.utc).replace(microsecond=0)


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def serve(handler):
    server = HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def run(entries, boundary, arriving=0, **extra_env):
    """entries: newest-first list of AdGuard entries. boundary: _time the fake VictoriaLogs reports as oldest."""
    sent, vl_queries = [], []

    class VL(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            vl_queries.append(parse_qs(urlparse(self.path).query)["query"][0])
            body = (json.dumps({"_time": boundary}) + "\n").encode() if boundary else b""
            self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
            self.wfile.write(body)

        def do_POST(self):  # noqa: N802
            body = self.rfile.read(int(self.headers["Content-Length"])).decode()
            sent.extend(json.loads(line) for line in body.splitlines())
            self.send_response(204); self.end_headers()

        def log_message(self, *a):
            pass

    served = {"n": 0}

    class AGH(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            q = parse_qs(urlparse(self.path).query)
            offset = int(q.get("offset", ["0"])[0])
            limit = int(q.get("limit", ["500"])[0])
            if "older_than" in q:                       # the real AdGuard only reaches ~10,000 entries this way
                pool = []
            else:
                if arriving and served["n"] and served["n"] % 3 == 0:     # new queries land between requests
                    for _ in range(arriving):
                        entries.insert(0, agh_entry(time=iso(NOW + timedelta(seconds=len(entries))),
                                                    domain=f"new{len(entries)}.test."))
                served["n"] += 1
                pool = entries[offset:offset + limit]
            body = json.dumps({"data": pool, "oldest": pool[-1]["time"] if pool else ""}).encode()
            self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    vl, agh = serve(VL), serve(AGH)
    env = {**os.environ, "PYTHONPATH": ROOT, "VLOGS_URL": f"http://127.0.0.1:{vl.server_address[1]}",
           "ADGUARD_INSTANCES": f"main=http://127.0.0.1:{agh.server_address[1]}",
           "ADGUARD_MAIN_USER": "u", "ADGUARD_MAIN_PASS": "p", "BACKFILL_PAUSE": "0", **extra_env}
    try:
        out = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "backfill_adguard.py")], env=env,
                             capture_output=True, text=True, timeout=60)
    finally:
        vl.shutdown(); agh.shutdown()
    return out, sent, vl_queries


def history(days_back):
    """One entry per day, newest first, from today back `days_back` days."""
    return [agh_entry(time=iso(NOW - timedelta(days=d)), domain=f"d{d}.test.") for d in range(days_back + 1)]


def test_copies_only_entries_older_than_the_boundary():
    entries = history(10)
    boundary = iso(NOW - timedelta(days=4))
    out, sent, queries = run(entries, boundary)
    assert out.returncode == 0, out.stderr
    assert sorted(r["domain"] for r in sent) == sorted(f"d{d}.test" for d in range(5, 11))     # strictly older
    assert all(r["_time"] < boundary.replace("Z", ".000Z") for r in sent)
    assert 'instance:"main"' in queries[0] and "sort by (_time)" in queries[0]
    assert "from offset 5" in out.stdout                                    # found the boundary by searching offsets
    assert "ALL DONE: 6 entries sent" in out.stdout


def test_dry_run_sends_nothing():
    out, sent, _ = run(history(10), iso(NOW - timedelta(days=4)), DRY_RUN="1")
    assert out.returncode == 0 and sent == []
    assert "DRY RUN" in out.stdout and "ALL DONE: 6 entries counted" in out.stdout


def test_stops_at_the_day_limit():
    out, sent, _ = run(history(40), iso(NOW - timedelta(days=4)), BACKFILL_DAYS="10")
    assert out.returncode == 0
    domains = {r["domain"] for r in sent}
    assert "d9.test" in domains and "d11.test" not in domains and "d40.test" not in domains   # d10 sits on the cutoff


def test_pages_through_a_long_history():
    entries = [agh_entry(time=iso(NOW - timedelta(minutes=m)), domain=f"m{m}.test.") for m in range(2, 1300)]
    out, sent, _ = run(entries, iso(NOW - timedelta(minutes=1)))
    assert out.returncode == 0 and len(sent) == 1298
    assert len({r["domain"] for r in sent}) == 1298                      # no duplicates across pages


def test_nothing_ingested_yet_means_no_boundary_and_nothing_sent():
    out, sent, _ = run(history(5), None)
    assert out.returncode == 0 and sent == [] and "nothing ingested yet" in out.stdout


def test_redaction_settings_are_applied():
    entries = [agh_entry(time=iso(NOW - timedelta(days=5)), client="10.0.0.5", domain="secret.test.")]
    out, sent, _ = run(entries, iso(NOW - timedelta(days=1)), ADGUARD_REDACT_DOMAINS_FOR="10.0.0.0/24")
    assert sent and sent[0]["domain"] == "[redacted]" and "secret" not in json.dumps(sent)


def test_new_queries_arriving_mid_run_cause_no_duplicates_and_no_loss():
    entries = [agh_entry(time=iso(NOW - timedelta(minutes=m)), domain=f"m{m}.test.") for m in range(2, 2300)]
    out, sent, _ = run(entries, iso(NOW - timedelta(minutes=1)), arriving=7)
    assert out.returncode == 0, out.stderr
    domains = [r["domain"] for r in sent if r["domain"].startswith("m")]
    assert len(domains) == len(set(domains)) == 2298                      # every old entry exactly once
    assert not [r for r in sent if r["domain"].startswith("new")]           # new entries are the collector's job
