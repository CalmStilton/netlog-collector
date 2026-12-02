"""One-off: copy OLDER AdGuard Home query-log history into VictoriaLogs.

The collector's first run only reads the newest ADGUARD_MAX_PAGES pages. This tool goes
further back, and writes only entries OLDER than the oldest record VictoriaLogs already
holds for each instance, so nothing is written twice. It is safe to stop and run again:
it resumes from the new oldest record.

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

import requests

from netlog_collector.adguard import PAGE, AdGuardSource
from netlog_collector.config import from_env
from netlog_collector.entry import FetchResult
from netlog_collector.sink import SinkError, VLogsSink, chunks


def oldest_ingested(vlogs_url, instance):
    """RFC 3339 time of the oldest AdGuard record already in VictoriaLogs for this instance, or None."""
    query = f'source:adguard instance:"{instance}" | sort by (_time) | limit 1 | fields _time'
    resp = requests.get(f"{vlogs_url}/select/logsql/query", params={"query": query}, timeout=120)
    resp.raise_for_status()
    for line in resp.text.splitlines():
        if line.strip():
            return json.loads(line).get("_time")
    return None


def get_page(source, older_than, retries=4):
    for attempt in range(retries):
        try:
            resp = source.session.get(f"{source.inst.url}/control/querylog",
                                      params={"limit": PAGE, "older_than": older_than},
                                      auth=(source.inst.user, source.inst.password), timeout=120)
            if resp.status_code == 200:
                return resp.json()
            print(f"  HTTP {resp.status_code} from AdGuard (try {attempt + 1}/{retries})", flush=True)
        except (requests.RequestException, ValueError) as exc:
            print(f"  {type(exc).__name__} (try {attempt + 1}/{retries})", flush=True)
        time.sleep(2 ** attempt)
    raise SystemExit("AdGuard did not answer; run again to resume")


def backfill_instance(cfg, inst, sink, days, dry, max_pages, pause):
    source = AdGuardSource(inst, cfg.adguard_max_pages, cfg.adguard_redact_for, cfg.adguard_exclude)
    start = oldest_ingested(cfg.vlogs_url, inst.name)
    if not start:
        print(f"{inst.name}: nothing ingested yet, so there is no boundary; let the collector run first.", flush=True)
        return 0
    cutoff_ms = int((time.time() - days * 86400) * 1000)
    print(f"{inst.name}: copying entries older than {start}, back {days} days"
          f"{' (DRY RUN: nothing is sent)' if dry else ''}", flush=True)
    older_than, sent, pages, oldest_seen = start, 0, 0, start
    while pages < max_pages:
        payload = get_page(source, older_than)
        data = payload.get("data") or []
        if not data:
            print(f"{inst.name}: reached the end of AdGuard's history", flush=True)
            break
        result, records, reached_cutoff = FetchResult(), [], False
        for raw in data:
            ts, entry = source._parse(raw, result)
            if ts is None:
                continue
            if ts < cutoff_ms:
                reached_cutoff = True
                continue
            if entry is not None:
                records.append(entry.record)
        if not dry:
            for part in chunks(records):
                try:
                    sink.send(part)
                except SinkError as exc:
                    raise SystemExit(f"{inst.name}: {exc}; run again to resume")
        sent += len(records)
        pages += 1
        oldest = payload.get("oldest")
        if oldest:
            oldest_seen = oldest
        if pages % 10 == 0:
            print(f"{inst.name}: {pages} pages, {sent} entries, now at {oldest_seen}", flush=True)
        if reached_cutoff or not oldest or oldest == older_than:
            print(f"{inst.name}: reached the {days}-day limit" if reached_cutoff else f"{inst.name}: no further pages",
                  flush=True)
            break
        older_than = oldest
        time.sleep(pause)
    print(f"{inst.name}: DONE, {sent} entries {'counted' if dry else 'sent'} in {pages} pages, oldest {oldest_seen}", flush=True)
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
