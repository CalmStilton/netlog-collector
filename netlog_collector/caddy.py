"""Caddy access-log source: who reaches the LAN names through the reverse proxy.

Reads Caddy's JSON access log (and its rolled, uncompressed backups) from a shared volume. Requests are summed per
minute, host, client address and status. Only the fields named below are read: the request path, query and headers
are never looked at, so they cannot reach a record even if the log still holds them.
"""
from __future__ import annotations

import glob
import json
import logging
import os
import re
import time
from typing import Optional

from .config import Config
from .entry import Entry, FetchResult, SourceError, iso_from_ms, parse_rfc3339

log = logging.getLogger(__name__)

BUCKET_MS = 60_000      # one record per minute and group
SETTLE_MS = 5_000       # a minute is read once it is 5 seconds old, so every line of it has been written
_HOST_OK = re.compile(r"[a-z0-9._:-]{1,100}")


def _clean_host(raw) -> str:
    host = str(raw or "").strip().lower()
    host = re.sub(r":\d+$", "", host) if host.count(":") == 1 else host
    return host if _HOST_OK.fullmatch(host) else "(invalid)"


class CaddySource:
    source = "caddy"
    instance = "proxy"
    # State position = the exclusive end (epoch ms) of the last minute read. Byte offsets are kept in memory per
    # file (by inode); after a restart the files are re-read and lines before the position are skipped.

    def __init__(self, cfg: Config, now=time.time):
        self.cfg = cfg
        self.path = cfg.caddy_access_log
        self.suffix = cfg.caddy_domain
        self.now = now
        self._offsets: dict = {}

    def _files(self) -> list:
        stem, ext = os.path.splitext(self.path)
        found = [p for p in glob.glob(glob.escape(stem) + "*" + glob.escape(ext)) if os.path.isfile(p)]
        if not found:
            raise SourceError(f"no access log found at {self.path} (is the log volume mounted?)")
        return sorted(found, key=lambda p: (os.stat(p).st_mtime, p))

    def _service(self, host: str) -> str:
        if host == "(invalid)":
            return host
        if host == self.suffix:
            return "(root)"
        if host.endswith("." + self.suffix):
            return host[: -len(self.suffix) - 1]
        return "(other)"

    def fetch(self, position: Optional[int]) -> FetchResult:
        result = FetchResult()
        end = int((self.now() * 1000 - SETTLE_MS) // BUCKET_MS * BUCKET_MS)
        if position is not None and end <= position:
            return result
        groups: dict = {}
        for path in self._files():
            try:
                st = os.stat(path)
                if position is not None and st.st_mtime * 1000 < position:
                    continue                                  # nothing in it can be newer than what was read
                self._read(path, st, position, end, groups, result)
            except OSError as exc:
                raise SourceError(f"cannot read {path} ({type(exc).__name__})") from exc
        for (minute, host, ip, status), (count, size) in groups.items():
            service = self._service(host)
            result.entries.append(Entry(
                id="|".join((str(minute), host, ip, status)), ts_ms=minute,
                record={"_time": iso_from_ms(minute), "_msg": f"{ip} → {service} {status} ×{count}",
                        "source": self.source, "instance": self.instance, "host": host, "service": service,
                        "client_ip": ip, "status": status, "status_class": f"{status[:1]}xx",
                        "blocked": "yes" if status == "403" else "no", "requests": count, "bytes": size}))
        result.seen_ts(end)
        return result

    def _read(self, path, st, position, end, groups, result) -> None:
        offset = self._offsets.get(st.st_ino, 0)
        if st.st_size < offset:
            offset = 0                                        # the file was truncated or replaced
        with open(path, "rb") as fh:
            fh.seek(offset)
            while True:
                raw = fh.readline()
                if not raw.endswith(b"\n"):
                    break                                     # nothing left, or a line still being written
                parsed = self._parse(raw)
                if parsed is None:
                    result.drop("malformed")
                elif parsed is False:
                    result.drop("incomplete")
                else:
                    ts_ms, host, ip, status, size = parsed
                    if ts_ms >= end:
                        break                                 # a minute still in progress; read it next time
                    if position is None or ts_ms >= position:
                        key = (ts_ms // BUCKET_MS * BUCKET_MS, host, ip, status)
                        count, total = groups.get(key, (0, 0))
                        groups[key] = (count + 1, total + size)
                offset += len(raw)
        self._offsets[st.st_ino] = offset

    @staticmethod
    def _parse(raw: bytes):
        """(ts_ms, host, client_ip, status, bytes); None if not JSON; False if a needed field is missing."""
        try:
            rec = json.loads(raw)
        except ValueError:
            return None
        if not isinstance(rec, dict):
            return None
        req = rec.get("request")
        req = req if isinstance(req, dict) else {}
        ip = str(req.get("client_ip") or req.get("remote_ip") or "").strip()
        status, ts = rec.get("status"), rec.get("ts")
        if not ip or not isinstance(status, int) or isinstance(status, bool) or ts is None:
            return False
        try:
            ts_ms = parse_rfc3339(ts) if isinstance(ts, str) else int(float(ts) * 1000)
        except (ValueError, OverflowError):
            return False
        size = rec.get("size")
        return ts_ms, _clean_host(req.get("host")), ip, str(status), size if isinstance(size, int) else 0
