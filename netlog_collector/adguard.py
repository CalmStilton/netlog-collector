"""AdGuard Home query log source."""
from __future__ import annotations

import hashlib
import ipaddress
import logging
from typing import Optional

import requests

from .config import AdGuardInstance
from .entry import Entry, FetchResult, SourceError, iso_from_ms, parse_rfc3339

log = logging.getLogger(__name__)

# Replies where AdGuard refused the lookup. Rewrites and SafeSearch substitutions are NOT blocks.
BLOCK_REASONS = frozenset({
    "FilteredBlackList",
    "FilteredSafeBrowsing",
    "FilteredParental",
    "FilteredInvalid",
    "FilteredBlockedService",
})
REDACTED = "[redacted]"
PAGE = 500


def _in(client: str, networks) -> bool:
    if not networks or not client:
        return False
    try:
        addr = ipaddress.ip_address(client)
    except ValueError:
        return False
    return any(addr in net for net in networks)


class AdGuardSource:
    source = "adguard"

    def __init__(self, inst: AdGuardInstance, max_pages: int = 20, redact_for=(), exclude=(),
                 session: Optional[requests.Session] = None, timeout: int = 20,
                 overlap_ms: int = 60_000):
        self.inst = inst
        self.instance = inst.name
        self.max_pages = max_pages
        self.redact_for = tuple(redact_for)
        self.exclude = tuple(exclude)
        self.session = session or requests.Session()
        self.timeout = timeout
        self.overlap_ms = overlap_ms

    def fetch(self, position: Optional[int]) -> FetchResult:
        result = FetchResult()
        stop_at = None if position is None else position - self.overlap_ms
        older_than = None
        url = f"{self.inst.url}/control/querylog"
        for _ in range(self.max_pages):
            params = {"limit": PAGE}
            if older_than:
                params["older_than"] = older_than
            try:
                resp = self.session.get(url, params=params, auth=(self.inst.user, self.inst.password),
                                        timeout=self.timeout)
            except requests.RequestException as exc:
                raise SourceError(f"{self.instance}: request failed ({type(exc).__name__})") from exc
            if resp.status_code != 200:
                raise SourceError(f"{self.instance}: HTTP {resp.status_code} from the query log")
            try:
                payload = resp.json()
                data = payload.get("data") or []
                oldest = payload.get("oldest")
            except (ValueError, AttributeError) as exc:
                raise SourceError(f"{self.instance}: query log reply is not the expected JSON") from exc
            if not data:
                break
            reached = False
            for raw in data:
                ts, entry = self._parse(raw, result)
                result.seen_ts(ts)
                if ts is not None and stop_at is not None and ts <= stop_at:
                    reached = True
                    continue
                if entry is not None:
                    result.entries.append(entry)
            if reached or not oldest or oldest == older_than:
                break
            older_than = oldest
        return result

    def _parse(self, raw: dict, result: FetchResult):
        try:
            ts = parse_rfc3339(raw["time"])
        except (KeyError, ValueError, TypeError):
            result.drop("bad_entry")
            return None, None
        client = str(raw.get("client") or "")
        if _in(client, self.exclude):
            result.drop("excluded")
            return ts, None
        question = raw.get("question") or {}
        domain = str(question.get("name") or "").rstrip(".")
        qtype = question.get("type")
        reason = raw.get("reason")
        entry_id = hashlib.sha1(f"{raw['time']}|{client}|{domain}|{qtype}|{reason}".encode()).hexdigest()

        info = raw.get("client_info") or {}
        rules = raw.get("rules") or []
        first_rule = rules[0] if rules and isinstance(rules[0], dict) else {}
        answers = raw.get("answer") or []
        answer = answers[0].get("value") if answers and isinstance(answers[0], dict) else None
        rule = first_rule.get("text")
        blocked = reason in BLOCK_REASONS

        if _in(client, self.redact_for):
            domain = REDACTED
            answer = REDACTED if answer else None
            rule = REDACTED if rule else None

        who = info.get("name") or client or "?"
        outcome = f"BLOCKED ({reason})" if blocked else (reason or "ok")
        record = {
            "_time": iso_from_ms(ts),
            "_msg": f"{who} {qtype or ''} {domain} -> {outcome}".replace("  ", " "),
            "source": self.source,
            "instance": self.instance,
            "client": client,
            "client_name": info.get("name"),
            "domain": domain,
            "qtype": qtype,
            "reason": reason,
            "blocked": blocked,
            "rule": rule,
            "filter_list_id": first_rule.get("filter_list_id"),
            "upstream": raw.get("upstream"),
            "elapsed_ms": _number(raw.get("elapsedMs")),
            "cached": raw.get("cached"),
            "answer": answer,
        }
        return ts, Entry(entry_id, ts, record)


def _number(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None
