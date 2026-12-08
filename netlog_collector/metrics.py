"""Counters, a Prometheus text renderer and the /metrics + /healthz listener."""
from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, Tuple

Labels = Tuple[Tuple[str, str], ...]


def _esc(value: str) -> str:
    return str(value).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


class Metrics:
    def __init__(self, clock=time.time):
        self._lock = threading.Lock()
        self._clock = clock
        self._started = clock()
        self._counters: Dict[Tuple[str, Labels], float] = {}
        self._last_ok: Dict[Tuple[str, str], float] = {}
        self._sources: set = set()
        self._gauges: Dict[Tuple[str, str], list] = {}

    def register(self, source: str, instance: str) -> None:
        with self._lock:
            self._sources.add((source, instance))

    def inc(self, name: str, labels: Dict[str, str], amount: float = 1) -> None:
        key = (name, tuple(sorted(labels.items())))
        with self._lock:
            self._counters[key] = self._counters.get(key, 0) + amount

    def replace_gauges(self, source: str, instance: str, gauges: list) -> None:
        """Replace everything a source last published: gauges is a list of (name, labels, value)."""
        with self._lock:
            self._gauges[(source, instance)] = [(n, tuple(sorted(l.items())), float(v)) for n, l, v in gauges]

    def success(self, source: str, instance: str) -> None:
        with self._lock:
            self._last_ok[(source, instance)] = self._clock()

    def healthy(self, max_age: float) -> bool:
        now = self._clock()
        with self._lock:
            for src in self._sources:
                last = self._last_ok.get(src, self._started)
                if now - last > max_age:
                    return False
        return True

    def render(self) -> str:
        with self._lock:
            lines = []
            names = sorted({n for n, _ in self._counters})
            for name in names:
                lines.append(f"# TYPE {name} counter")
                for (n, labels), value in sorted(self._counters.items()):
                    if n == name:
                        lab = ",".join(f'{k}="{_esc(v)}"' for k, v in labels)
                        lines.append(f"{name}{{{lab}}} {value:g}")
            lines.append("# TYPE netlog_last_success_timestamp_seconds gauge")
            for (s, i), ts in sorted(self._last_ok.items()):
                lines.append(f'netlog_last_success_timestamp_seconds{{source="{_esc(s)}",instance="{_esc(i)}"}} {ts:.0f}')
            by_name: Dict[str, list] = {}
            for rows in self._gauges.values():
                for n, labels, value in rows:
                    by_name.setdefault(n, []).append((labels, value))
            for name in sorted(by_name):
                lines.append(f"# TYPE {name} gauge")
                for labels, value in sorted(by_name[name]):
                    lab = ",".join(f'{k}="{_esc(v)}"' for k, v in labels)
                    lines.append(f"{name}{{{lab}}} {value:g}")
            lines.append("# TYPE netlog_up gauge")
            lines.append("netlog_up 1")
            return "\n".join(lines) + "\n"


def serve(metrics: Metrics, port: int, max_age: float) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            if self.path == "/metrics":
                body, code, ctype = metrics.render().encode(), 200, "text/plain; version=0.0.4"
            elif self.path == "/healthz":
                ok = metrics.healthy(max_age)
                body, code, ctype = (b"ok\n" if ok else b"stale\n"), (200 if ok else 503), "text/plain"
            else:
                body, code, ctype = b"not found\n", 404, "text/plain"
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):  # quiet
            pass

    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server
