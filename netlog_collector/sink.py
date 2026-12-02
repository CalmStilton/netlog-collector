"""Writes JSON lines to VictoriaLogs."""
from __future__ import annotations

import json
from typing import Iterable, List

import requests

BATCH = 1000
QUERY = "_stream_fields=source,instance&_time_field=_time&_msg_field=_msg"


class SinkError(Exception):
    """VictoriaLogs did not accept a batch."""


class VLogsSink:
    def __init__(self, base_url: str, session: requests.Session | None = None, timeout: int = 30):
        self.url = f"{base_url.rstrip('/')}/insert/jsonline?{QUERY}"
        self.session = session or requests.Session()
        self.timeout = timeout

    def send(self, records: List[dict]) -> None:
        """Send one batch (at most BATCH records). Raises SinkError on any failure."""
        if not records:
            return
        if len(records) > BATCH:
            raise ValueError("batch too large")
        body = "\n".join(json.dumps(r, separators=(",", ":"), ensure_ascii=False) for r in records)
        try:
            resp = self.session.post(
                self.url,
                data=body.encode("utf-8"),
                headers={"Content-Type": "application/stream+json"},
                timeout=self.timeout,
            )
        except requests.RequestException as exc:
            raise SinkError(f"VictoriaLogs unreachable: {type(exc).__name__}") from exc
        if resp.status_code not in (200, 204):
            raise SinkError(f"VictoriaLogs returned HTTP {resp.status_code}")


def chunks(items: List, size: int = BATCH) -> Iterable[List]:
    for i in range(0, len(items), size):
        yield items[i:i + size]
