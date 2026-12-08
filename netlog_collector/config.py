"""Configuration from environment variables (see docs/design.md, section 7)."""
from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass, field
from typing import Mapping


class ConfigError(Exception):
    """Raised for an invalid or incomplete configuration."""


@dataclass(frozen=True)
class AdGuardInstance:
    name: str
    url: str
    user: str
    password: str


@dataclass(frozen=True)
class Config:
    vlogs_url: str = "http://victorialogs:9428"
    poll_interval: int = 60
    state_dir: str = "/state"
    log_level: str = "INFO"
    metrics_port: int = 9140
    adguard: tuple = ()
    adguard_max_pages: int = 20
    adguard_redact_for: tuple = ()
    adguard_exclude: tuple = ()
    unifi_url: str = ""
    unifi_user: str = ""
    unifi_pass: str = field(default="", repr=False)
    unifi_site: str = "default"
    unifi_verify_tls: bool = False
    unifi_logs: tuple = ("all", "threat-alert")
    unifi_backfill_hours: int = 24
    unifi_redact: tuple = ()  # ((key, frozenset of param names), ...)
    unifi_flows: bool = False
    unifi_flows_backfill_hours: int = 1
    cloudflare: bool = False
    cloudflare_token: str = field(default="", repr=False)
    cloudflare_zone: str = ""
    cloudflare_backfill_hours: int = 24
    caddy_access_log: str = ""
    caddy_domain: str = ""
    meraki_api_key: str = field(default="", repr=False)
    meraki_org_id: str = ""
    meraki_base_url: str = "https://api.meraki.com/api/v1"
    meraki_poll_interval: int = 300

    def redact_map(self) -> dict:
        return {key: set(params) for key, params in self.unifi_redact}


def _bool(value: str) -> bool:
    return value.strip().lower() in ("1", "true", "yes", "on")


def _int(env: Mapping, name: str, default: int, minimum: int = 0) -> int:
    raw = env.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ConfigError(f"{name} must be a whole number, got {raw!r}")
    if value < minimum:
        raise ConfigError(f"{name} must be at least {minimum}")
    return value


def _networks(env: Mapping, name: str) -> tuple:
    out = []
    for item in env.get(name, "").split(","):
        item = item.strip()
        if not item:
            continue
        try:
            out.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            raise ConfigError(f"{name}: {item!r} is not an IP address or CIDR range")
    return tuple(out)


def _env_name(instance: str) -> str:
    return re.sub(r"[^A-Z0-9]", "_", instance.upper())


def from_env(env: Mapping | None = None) -> Config:
    env = os.environ if env is None else env

    instances = []
    raw = env.get("ADGUARD_INSTANCES", "").strip()
    seen = set()
    for item in filter(None, (p.strip() for p in raw.split(","))):
        if "=" not in item:
            raise ConfigError(f"ADGUARD_INSTANCES entry {item!r} must look like name=url")
        name, url = (x.strip() for x in item.split("=", 1))
        if not re.fullmatch(r"[A-Za-z0-9_-]+", name):
            raise ConfigError(f"AdGuard instance name {name!r} may only use letters, digits, - and _")
        if not url.startswith(("http://", "https://")):
            raise ConfigError(f"AdGuard instance {name!r}: url must start with http:// or https://")
        if name in seen:
            raise ConfigError(f"AdGuard instance {name!r} listed twice")
        seen.add(name)
        prefix = f"ADGUARD_{_env_name(name)}"
        user, password = env.get(f"{prefix}_USER", ""), env.get(f"{prefix}_PASS", "")
        if not user or not password:
            raise ConfigError(f"AdGuard instance {name!r}: set {prefix}_USER and {prefix}_PASS")
        instances.append(AdGuardInstance(name, url.rstrip("/"), user, password))

    unifi_url = env.get("UNIFI_URL", "").strip().rstrip("/")
    unifi_user, unifi_pass = env.get("UNIFI_USER", ""), env.get("UNIFI_PASS", "")
    if unifi_url:
        if not unifi_url.startswith(("http://", "https://")):
            raise ConfigError("UNIFI_URL must start with http:// or https://")
        if not unifi_user or not unifi_pass:
            raise ConfigError("UNIFI_URL is set, so UNIFI_USER and UNIFI_PASS are required")

    redact = []
    for item in filter(None, (p.strip() for p in env.get("UNIFI_REDACT", "").split(","))):
        if ":" not in item:
            raise ConfigError(f"UNIFI_REDACT entry {item!r} must look like KEY:PARAM")
        key, param = (x.strip() for x in item.split(":", 1))
        redact.append((key, param.lower()))
    grouped: dict = {}
    for key, param in redact:
        grouped.setdefault(key, set()).add(param)

    feeds = tuple(f.strip() for f in env.get("UNIFI_LOGS", "all,threat-alert").split(",") if f.strip())
    if unifi_url and not feeds:
        raise ConfigError("UNIFI_LOGS is empty")

    flows = _bool(env.get("UNIFI_FLOWS", "false"))
    if flows and not unifi_url:
        raise ConfigError("UNIFI_FLOWS is on, so UNIFI_URL is required")

    cloudflare = _bool(env.get("CLOUDFLARE_ANALYTICS", "false"))
    cf_token = env.get("CLOUDFLARE_API_TOKEN", "").strip()
    cf_zone = env.get("CLOUDFLARE_ZONE", "").strip().lower()
    if cloudflare:
        if not cf_token:
            raise ConfigError("CLOUDFLARE_ANALYTICS is on, so CLOUDFLARE_API_TOKEN is required")
        if not cf_zone:
            raise ConfigError("CLOUDFLARE_ANALYTICS is on, so CLOUDFLARE_ZONE (the domain to read) is required")
        if not re.fullmatch(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+", cf_zone):
            raise ConfigError(f"CLOUDFLARE_ZONE {cf_zone!r} must be a domain name such as example.com")

    caddy_log = env.get("CADDY_ACCESS_LOG", "").strip()
    caddy_domain = env.get("CADDY_DOMAIN", "").strip().lower()
    if caddy_log:
        if not caddy_domain:
            raise ConfigError("CADDY_ACCESS_LOG is set, so CADDY_DOMAIN (the proxy's domain, such as lan.example.com) "
                              "is required")
        if not re.fullmatch(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+", caddy_domain):
            raise ConfigError(f"CADDY_DOMAIN {caddy_domain!r} must be a domain name such as lan.example.com")

    meraki_key = env.get("MERAKI_API_KEY", "").strip()
    meraki_org = env.get("MERAKI_ORG_ID", "").strip()
    meraki_base = env.get("MERAKI_BASE_URL", "https://api.meraki.com/api/v1").strip().rstrip("/")
    if meraki_key:
        if meraki_org and not meraki_org.isdigit():
            raise ConfigError("MERAKI_ORG_ID must be the organisation's number (digits only)")
        if not meraki_base.startswith("https://"):
            raise ConfigError("MERAKI_BASE_URL must start with https:// (the API key is sent to it)")

    return Config(
        vlogs_url=env.get("VLOGS_URL", "http://victorialogs:9428").strip().rstrip("/"),
        poll_interval=_int(env, "POLL_INTERVAL", 60, 5),
        state_dir=env.get("STATE_DIR", "/state"),
        log_level=env.get("LOG_LEVEL", "INFO").upper(),
        metrics_port=_int(env, "METRICS_PORT", 9140, 0),
        adguard=tuple(instances),
        adguard_max_pages=_int(env, "ADGUARD_MAX_PAGES", 20, 1),
        adguard_redact_for=_networks(env, "ADGUARD_REDACT_DOMAINS_FOR"),
        adguard_exclude=_networks(env, "ADGUARD_EXCLUDE_CLIENTS"),
        unifi_url=unifi_url,
        unifi_user=unifi_user,
        unifi_pass=unifi_pass,
        unifi_site=env.get("UNIFI_SITE", "default").strip() or "default",
        unifi_verify_tls=_bool(env.get("UNIFI_VERIFY_TLS", "false")),
        unifi_logs=feeds or ("all", "threat-alert"),
        unifi_backfill_hours=_int(env, "UNIFI_BACKFILL_HOURS", 24, 1),
        unifi_redact=tuple((k, frozenset(v)) for k, v in grouped.items()),
        unifi_flows=flows,
        unifi_flows_backfill_hours=_int(env, "UNIFI_FLOWS_BACKFILL_HOURS", 1, 1),
        cloudflare=cloudflare,
        cloudflare_token=cf_token,
        cloudflare_zone=cf_zone,
        cloudflare_backfill_hours=_int(env, "CLOUDFLARE_BACKFILL_HOURS", 24, 1),
        caddy_access_log=caddy_log,
        caddy_domain=caddy_domain,
        meraki_api_key=meraki_key,
        meraki_org_id=meraki_org,
        meraki_base_url=meraki_base,
        meraki_poll_interval=_int(env, "MERAKI_POLL_INTERVAL", 300, 60),
    )
