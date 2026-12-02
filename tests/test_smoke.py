"""End to end: real process, fake AdGuard and fake VictoriaLogs on localhost."""
import json
import os
import signal
import subprocess
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from tests.conftest import agh_entry, agh_page


def serve(handler):
    server = HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def test_collector_end_to_end(tmp_path):
    received = []

    class VL(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            body = self.rfile.read(int(self.headers["Content-Length"])).decode()
            received.extend(json.loads(line) for line in body.splitlines())
            self.send_response(204)
            self.end_headers()

        def log_message(self, *a):
            pass

    class AGH(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            older = parse_qs(urlparse(self.path).query).get("older_than")
            page = {"data": [], "oldest": ""} if older else agh_page([
                agh_entry(time="2026-01-02T03:04:06Z", domain="ads.test.", reason="FilteredBlackList"),
                agh_entry(time="2026-01-02T03:04:05Z", domain="ok.test.")])
            body = json.dumps(page).encode()
            self.send_response(200 if self.headers.get("Authorization", "").startswith("Basic ") else 401)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    vl, agh = serve(VL), serve(AGH)
    env = {**os.environ, "VLOGS_URL": f"http://127.0.0.1:{vl.server_address[1]}",
           "ADGUARD_INSTANCES": f"main=http://127.0.0.1:{agh.server_address[1]}",
           "ADGUARD_MAIN_USER": "u", "ADGUARD_MAIN_PASS": "p",
           "STATE_DIR": str(tmp_path), "POLL_INTERVAL": "5", "METRICS_PORT": "19140"}
    proc = subprocess.Popen([sys.executable, "-m", "netlog_collector"], env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        deadline = time.time() + 15
        while len(received) < 2 and time.time() < deadline:
            time.sleep(0.1)
        assert [r["domain"] for r in received] == ["ok.test", "ads.test"]
        assert received[1]["blocked"] is True and received[0]["source"] == "adguard"
        metrics = urllib.request.urlopen("http://127.0.0.1:19140/metrics").read().decode()
        assert 'netlog_records_sent_total{instance="main",source="adguard"} 2' in metrics
        assert urllib.request.urlopen("http://127.0.0.1:19140/healthz").status == 200
    finally:
        proc.send_signal(signal.SIGTERM)
        out, _ = proc.communicate(timeout=40)
        vl.shutdown(); agh.shutdown()
    assert proc.returncode == 0, out
    state = json.loads((tmp_path / "adguard_main.json").read_text())
    assert state["position"] and len(state["seen"]) == 2
    assert "p" not in out.split() and "ADGUARD_MAIN_PASS" not in out       # no credentials in the log
