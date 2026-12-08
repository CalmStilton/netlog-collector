"""Shared types and time helpers."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional


class SourceError(Exception):
    """A source could not be read (network error, bad login, unexpected response)."""


@dataclass(frozen=True)
class Entry:
    id: str
    ts_ms: int
    record: dict


@dataclass
class FetchResult:
    entries: List[Entry] = field(default_factory=list)
    newest_ms: Optional[int] = None          # newest timestamp seen, even for dropped entries
    drops: Dict[str, int] = field(default_factory=dict)
    # Optional gauges for /metrics: (name, labels, value). A source that sets this (even to []) replaces its whole
    # previous set, so a device that disappears also disappears from /metrics.
    gauges: Optional[list] = None

    def drop(self, reason: str) -> None:
        self.drops[reason] = self.drops.get(reason, 0) + 1

    def seen_ts(self, ts_ms: Optional[int]) -> None:
        if ts_ms is not None and (self.newest_ms is None or ts_ms > self.newest_ms):
            self.newest_ms = ts_ms


_RFC3339 = re.compile(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(\.\d+)?(Z|[+-]\d{2}:\d{2})?$")


def parse_rfc3339(value: str) -> int:
    """RFC 3339 timestamp (any fractional precision) to epoch milliseconds."""
    m = _RFC3339.match(str(value).strip())
    if not m:
        raise ValueError(f"not an RFC 3339 timestamp: {value!r}")
    base, frac, tz = m.groups()
    micro = (frac or ".0")[1:7].ljust(6, "0")
    tz = "+00:00" if tz in (None, "Z") else tz
    dt = datetime.fromisoformat(f"{base}.{micro}{tz}")
    return int(dt.timestamp() * 1000)


def iso_from_ms(ms: int) -> str:
    dt = datetime.fromtimestamp(ms / 1000, tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{int(ms % 1000):03d}Z"
