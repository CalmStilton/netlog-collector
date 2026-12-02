"""Per-source position and dedup state, saved atomically."""
from __future__ import annotations

import json
import logging
import os
from collections import deque
from typing import Iterable, Optional

log = logging.getLogger(__name__)

MAX_SEEN = 5000


class State:
    def __init__(self, path: str, max_seen: int = MAX_SEEN):
        self.path = path
        self.max_seen = max_seen
        self.position: Optional[int] = None
        self._order: deque = deque()
        self._set: set = set()
        self._load()

    def _load(self) -> None:
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            pos = data["position"]
            seen = data["seen"]
            if (pos is not None and not isinstance(pos, int)) or not isinstance(seen, list):
                raise ValueError("unexpected shape")
        except FileNotFoundError:
            return
        except (ValueError, KeyError, TypeError, OSError) as exc:
            log.warning("state file %s is unreadable (%s); starting fresh", self.path, exc)
            return
        self.position = pos
        for item in seen[-self.max_seen:]:
            self._remember(str(item))

    def _remember(self, item: str) -> None:
        if item in self._set:
            return
        self._order.append(item)
        self._set.add(item)
        while len(self._order) > self.max_seen:
            self._set.discard(self._order.popleft())

    def has_seen(self, item: str) -> bool:
        return item in self._set

    def add_seen(self, items: Iterable[str]) -> None:
        for item in items:
            self._remember(item)

    def save(self) -> None:
        directory = os.path.dirname(self.path) or "."
        os.makedirs(directory, exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump({"position": self.position, "seen": list(self._order)}, fh)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.path)
