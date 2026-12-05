"""Spot requests that probe for files holding secrets.

Only the category is ever kept; callers must drop the path itself (it can contain secrets such as webhook ids).
"""
from __future__ import annotations

import re
from typing import Optional
from urllib.parse import unquote

# First match wins, so more specific categories come first. Patterns see the lower-cased, URL-decoded path and
# are written so that the author's own pages (Home Assistant backups and error log, Frigate logs) do not match.
_RULES = (
    ("env-file", r"(^|/)\.env[^/]*$"),
    ("vcs", r"(^|/)\.(git|svn|hg)(/|$)"),
    ("cloud-credentials",
     r"(^|/)\.(aws|azure|gcloud|docker|kube)(/|$)|aws[_-]?credentials|(^|/)credentials(\.[a-z0-9]+)?$"),
    ("keys", r"(^|/)\.ssh(/|$)|(^|/)id_(rsa|dsa|ecdsa|ed25519)[^/]*$|\.(pem|key|ppk|p12|pfx)$"),
    ("db-dump", r"\.sql(\.[a-z0-9]+)?$|(^|/)(db|database|mysql|dump|data)\.(zip|tar|tgz|gz|7z|rar)$"),
    ("config",
     r"(^|/)(wp-config[^/]*|config\.(json|ya?ml|php|inc|ini)|configuration\.(php|ya?ml)|settings\.(py|json)"
     r"|web\.config|\.htpasswd|\.htaccess|\.npmrc|\.pypirc|secrets?\.(json|ya?ml|txt)|docker-compose\.ya?ml"
     r"|application\.(properties|ya?ml)|appsettings[^/]*\.json)$"),
    ("backup",
     r"(^|/)(backups?|site|www|wwwroot|html|public_html|web)\.(zip|tar|tgz|gz|7z|rar)$|\.(bak|old|orig|save|swp)$|~$"),
    ("logs", r"\.log(\.\d+)?$"),
    ("system", r"(^|/)etc/(passwd|shadow|hosts)\b|(^|/)proc/(self|version)|\.\./|(^|/)(win|boot)\.ini$"),
    ("admin-probe",
     r"(^|/)(phpmyadmin|pma|adminer|wp-admin|wp-login\.php|xmlrpc\.php|server-status|actuator|cgi-bin|manager/html)"
     r"(/|$|\.php)"),
)

_COMPILED = tuple((name, re.compile(pattern)) for name, pattern in _RULES)

# Everything except admin-probe: those paths hold no secrets, they only show someone looking for admin pages.
SECRET_CATEGORIES = frozenset(name for name, _ in _RULES if name != "admin-probe")


def classify(path) -> Optional[str]:
    """The probe category of a request path, or None for an ordinary path."""
    if not path:
        return None
    text = str(path)
    for _ in range(2):                      # %2e%2e, and double-encoded variants
        text = unquote(text)
    text = text.lower()
    for name, rx in _COMPILED:
        if rx.search(text):
            return name
    return None
