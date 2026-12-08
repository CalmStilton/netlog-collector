"""Entry point: python -m netlog_collector"""
from __future__ import annotations

import logging
import os
import signal
import sys
import threading

from . import __version__
from .adguard import AdGuardSource
from .caddy import CaddySource
from .cloudflare import CloudflareSource
from .config import ConfigError, from_env
from .meraki import MerakiSource
from .metrics import Metrics, serve
from .runner import Runner
from .sink import VLogsSink
from .state import State
from .unifi import UnifiFlowsSource, UnifiSource


def build_sources(cfg) -> list:
    sources = [AdGuardSource(inst, cfg.adguard_max_pages, cfg.adguard_redact_for, cfg.adguard_exclude)
               for inst in cfg.adguard]
    if cfg.unifi_url:
        sources.append(UnifiSource(cfg))
        if cfg.unifi_flows:
            sources.append(UnifiFlowsSource(cfg))
    if cfg.cloudflare:
        sources.append(CloudflareSource(cfg))
    if cfg.caddy_access_log:
        sources.append(CaddySource(cfg))
    if cfg.meraki_api_key:
        sources.append(MerakiSource(cfg))
    return sources


def main() -> int:
    try:
        cfg = from_env()
    except ConfigError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 2
    logging.basicConfig(level=getattr(logging, cfg.log_level, logging.INFO),
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    log = logging.getLogger("netlog_collector")

    sources = build_sources(cfg)
    if not sources:
        print("configuration error: nothing to do; set ADGUARD_INSTANCES, UNIFI_URL, CLOUDFLARE_ANALYTICS, CADDY_ACCESS_LOG and/or MERAKI_API_KEY", file=sys.stderr)
        return 2

    metrics = Metrics()
    sink = VLogsSink(cfg.vlogs_url)
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())

    runners = []
    intervals = []
    for src in sources:
        path = os.path.join(cfg.state_dir, f"{src.source}_{src.instance}.json")
        interval = getattr(src, "interval", cfg.poll_interval)          # a source may poll less often than the rest
        intervals.append(interval)
        runners.append(Runner(src, State(path), sink, metrics, interval, stop))
    if cfg.metrics_port:
        serve(metrics, cfg.metrics_port, max_age=max(intervals) * 3 + 60)

    log.info("netlog-collector %s starting: %s", __version__,
             ", ".join(f"{s.source}/{s.instance}" for s in sources))
    for r in runners:
        r.start()
    stop.wait()
    log.info("stopping")
    for r in runners:
        r.join(timeout=35)
    return 0


if __name__ == "__main__":
    sys.exit(main())
