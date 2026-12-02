"""One-off: copy OLDER AdGuard Home query-log history into VictoriaLogs.

The collector's first run only reads the newest ADGUARD_MAX_PAGES pages. This tool goes
further back, and writes only entries OLDER than the oldest record VictoriaLogs already
holds for each instance, so nothing is written twice. It is safe to stop and run again:
it resumes from the new oldest record.

Why `offset` paging: AdGuard's `older_than` cursor only reaches about the newest 10,000
entries, but `offset` reaches the whole retained log. New queries arriving while this runs
shift offsets, so every page is filtered against a "frontier" (the oldest entry already
sent) and overlapping entries are skipped.

Run it where the collector's settings are available (same environment variables):

  python tools/backfill_adguard.py

Extra settings:
  BACKFILL_DAYS       how far back to go (default 30; match VictoriaLogs' retention,
                      older entries are rejected anyway)
  DRY_RUN=1           read and count, send nothing
  BACKFILL_MAX_PAGES  stop after this many pages per instance (default 20000)
  BACKFILL_PAUSE      seconds to wait between pages (default 0.2)
"""
import json
import os
import sys
import time
from datetime import datetime

import requests

from netlog_collector.adguard import PAGE, AdGuardSource
from netlog_collector.config import from_env
from netlog_collector.entry import _RFC3339, FetchResult
from netlog_collector.sink import SinkError, VLogsSink, chunks


def to_ns(value):
    """RFC 3339 timestamp to integer nanoseconds (AdGuard stamps entries to the nanosecond)."""
    m = _RFC3339.match(str(value).strip())
    if not m:
        raise ValueError(f"not an RFC 3339 timestamp: {value!r}")
    base, frac, tz = m.groups()
    tz = "+00:00" if tz in (None, "Z") else tz
    seconds = int(datetime.fromisoformat(f"{base}{tz}").timestamp())
    return seconds * 10**9 + int((frac or ".0")[1:10].ljust(9, "0"))


def oldest_ingested(vlogs_url, instance):
    """RFC 3339 time of the oldest AdGuard record already in VictoriaLogs for this instance, or None."""
    query = f'source:adguard instance:"{instance}" | sort by (_time) | limit 1 | fields _time'
    resp = requests.get(f"{vlogs_url}/select/logsql/query", params={"query": query}, timeout=120)
    resp.raise_for_status()
    for line in resp.text.splitlines():
        if line.strip():
            return json.loads(line).get("_time")
    return None


def get_page(source, offset, limit, retries=4):
    for attempt in range(retries):
        try:
            resp = source.session.get(f"{source.inst.url}/control/querylog",
                                      params={"limit": limit, "offset": offset},
                                      auth=(source.inst.user, source.inst.password), timeout=180)
            if resp.status_code == 200:
                return resp.json().get("data") or []
            print(f"  HTTP {resp.status_code} from AdGuard (try {attempt + 1}/{retries})", flush=True)
        except (requests.RequestException, ValueError) as exc:
            print(f"  {type(exc).__name__} (try {attempt + 1}/{retries})", flush=True)
        time.sleep(2 ** attempt)
    raise SystemExit("AdGuard did not answer; run again to resume")


def time_at(source, offset):
    """Nanosecond timestamp of the entry at this offset, or None past the end of the log."""
    data = get_page(source, offset, 1)
    return to_ns(data[0]["time"]) if data else None


def first_offset_older_than(source, frontier_ns):
    """Smallest offset whose entry is older than the frontier (entries are newest first)."""
    def older(off):
        t = time_at(source, off)
        return t is None or t < frontier_ns

    if older(0):
        return 0
    lo, hi = 0, 1024                      # lo is known not older; find hi that is
    while not older(hi):
        lo, hi = hi, hi * 2
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if older(mid):
            hi = mid
        else:
            lo = mid
    return hi


def backfill_instance(cfg, inst, sink, days, dry, max_pages, pause):
    source = AdGuardSource(inst, cfg.adguard_max_pages, cfg.adguard_redact_for, cfg.adguard_exclude)
    start = oldest_ingested(cfg.vlogs_url, inst.name)
    if not start:
        print(f"{inst.name}: nothing ingested yet, so there is no boundary; let the collector run first.", flush=True)
        return 0
    cutoff_ns = int((time.time() - days * 86400) * 10**9)
    # VictoriaLogs holds times to the millisecond: treat everything from that millisecond on as already stored.
    frontier = (to_ns(start) // 10**6) * 10**6
    offset = first_offset_older_than(source, frontier)
    print(f"{inst.name}: stored history begins at {start}; copying older entries from offset {offset}, "
          f"back {days} days{' (DRY RUN: nothing is sent)' if dry else ''}", flush=True)
    sent, pages, oldest_seen = 0, 0, start
    while pages < max_pages:
        data = get_page(source, offset, PAGE)
        if not data:
            print(f"{inst.name}: reached the end of AdGuard's history", flush=True)
            break
        result, records, reached_cutoff = FetchResult(), [], False
        for raw in data:                                           # newest first
            try:
                t = to_ns(raw["time"])
            except (KeyError, ValueError):
                result.drop("bad_entry")
                continue
            if t >= frontier:
                continue                                           # already sent or already stored (offset shifted)
            if t < cutoff_ns:
                reached_cutoff = True
                continue
            ts, entry = source._parse(raw, result)
            if entry is not None:
                records.append(entry.record)
            frontier = min(frontier, t)                            # strictly older than everything sent so far
            oldest_seen = raw["time"]
        if not dry:
            for part in chunks(records):
                try:
                    sink.send(part)
                except SinkError as exc:
                    raise SystemExit(f"{inst.name}: {exc}; run again to resume")
        sent += len(records)
        pages += 1
        offset += len(data)
        if pages % 10 == 0:
            print(f"{inst.name}: {pages} pages, {sent} entries, now at {oldest_seen}", flush=True)
        if reached_cutoff:
            print(f"{inst.name}: reached the {days}-day limit", flush=True)
            break
        if len(data) < PAGE:
            print(f"{inst.name}: reached the end of AdGuard's history", flush=True)
            break
        time.sleep(pause)
    print(f"{inst.name}: DONE, {sent} entries {'counted' if dry else 'sent'} in {pages} pages, oldest {oldest_seen}",
          flush=True)
    return sent


def main():
    cfg = from_env()
    if not cfg.adguard:
        sys.exit("ADGUARD_INSTANCES is not set")
    days = int(os.environ.get("BACKFILL_DAYS", "30"))
    dry = os.environ.get("DRY_RUN", "") not in ("", "0", "false")
    max_pages = int(os.environ.get("BACKFILL_MAX_PAGES", "20000"))
    pause = float(os.environ.get("BACKFILL_PAUSE", "0.2"))
    sink = VLogsSink(cfg.vlogs_url)
    total = sum(backfill_instance(cfg, inst, sink, days, dry, max_pages, pause) for inst in cfg.adguard)
    print(f"ALL DONE: {total} entries {'counted' if dry else 'sent'}", flush=True)


if __name__ == "__main__":
    main()
