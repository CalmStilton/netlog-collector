"""One polling loop per source."""
from __future__ import annotations

import logging
import threading
import time
from typing import Callable

from .entry import SourceError
from .metrics import Metrics
from .sink import SinkError, VLogsSink, chunks
from .state import State

log = logging.getLogger(__name__)

MAX_BACKOFF = 300


class Runner(threading.Thread):
    def __init__(self, source, state: State, sink: VLogsSink, metrics: Metrics, interval: int,
                 stop: threading.Event):
        super().__init__(name=f"{source.source}-{source.instance}", daemon=True)
        self.source, self.state, self.sink = source, state, sink
        self.metrics, self.interval, self.stop_event = metrics, interval, stop
        self.labels = {"source": source.source, "instance": source.instance}
        self.metrics.register(source.source, source.instance)

    def poll_once(self) -> int:
        """Fetch, dedup, send, then save. Returns the number of records sent."""
        result = self.source.fetch(self.state.position)
        if result.gauges is not None:
            self.metrics.replace_gauges(self.source.source, self.source.instance, result.gauges)
        for reason, count in result.drops.items():
            self.metrics.inc("netlog_dropped_total", {**self.labels, "reason": reason}, count)
        fresh = [e for e in result.entries if not self.state.has_seen(e.id)]
        fresh.sort(key=lambda e: e.ts_ms)
        sent = 0
        for batch in chunks(fresh):
            self.sink.send([e.record for e in batch])         # raises SinkError; position unchanged
            self.state.add_seen(e.id for e in batch)
            self.state.save()
            sent += len(batch)
            self.metrics.inc("netlog_records_sent_total", self.labels, len(batch))
        newest = result.newest_ms
        if newest is not None and (self.state.position is None or newest > self.state.position):
            self.state.position = newest
        self.state.save()
        return sent

    def run(self) -> None:
        failures = 0
        while not self.stop_event.is_set():
            wait = self.interval
            try:
                sent = self.poll_once()
                self.metrics.success(self.source.source, self.source.instance)
                if sent:
                    log.info("%s/%s: sent %d records", self.source.source, self.source.instance, sent)
                failures = 0
            except (SourceError, SinkError) as exc:
                failures += 1
                self.metrics.inc("netlog_poll_errors_total", self.labels)
                wait = min(self.interval * 2 ** (failures - 1), MAX_BACKOFF)
                log.warning("%s/%s: %s (retry in %ds)", self.source.source, self.source.instance, exc, wait)
            except Exception:  # keep the loop alive; one bad poll must not kill the source
                failures += 1
                self.metrics.inc("netlog_poll_errors_total", self.labels)
                wait = min(self.interval * 2 ** (failures - 1), MAX_BACKOFF)
                log.exception("%s/%s: unexpected error (retry in %ds)", self.source.source,
                              self.source.instance, wait)
            self.stop_event.wait(wait)
