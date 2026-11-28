"""The sites Atlas may use in its own browser, and at which level.

A grant is for one site and covers its subdomains: ``lovable.dev`` covers ``www.lovable.dev``, never
``notlovable.dev`` or ``lovable.dev.evil.test``. IP addresses and ``localhost`` match only exactly.
Levels: ``read`` (open and read pages) and ``act`` (also click, type and choose). The most specific
matching grant wins, so ``act`` on ``example.com`` with ``read`` on ``billing.example.com`` leaves
billing read-only. No grant means no access: an empty list allows nothing.
"""
from __future__ import annotations

import ipaddress
import json
import os
import time
from pathlib import Path
from urllib.parse import urlsplit

from .._filelock import exclusive_lock

READ, ACT = "read", "act"
LEVELS = (READ, ACT)
_RANK = {READ: 1, ACT: 2}

#: Shared suffixes under which anyone can have a site: a grant must name the exact site beneath them.
SHARED_SUFFIXES = frozenset({
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "com.au", "net.au", "org.au", "co.in", "net.in", "org.in",
    "co.jp", "co.nz", "com.br", "com.cn", "com.mx", "co.za", "com.sg", "com.tr", "co.kr",
    "github.io", "gitlab.io", "vercel.app", "netlify.app", "pages.dev", "workers.dev", "herokuapp.com",
    "lovable.app", "web.app", "firebaseapp.com", "appspot.com", "azurewebsites.net", "cloudfront.net",
    "s3.amazonaws.com", "blogspot.com", "wordpress.com", "glitch.me", "replit.app", "onrender.com",
    "fly.dev", "ngrok.io", "ngrok-free.app", "trycloudflare.com",
})
_LABEL_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")


def normalize_site(value: str) -> str | None:
    """A site name from a bare host or an address: ``'https://WWW.Lovable.dev:443/x'`` → ``'www.lovable.dev'``.

    None for anything that isn't a single, specific web site (wildcards, paths only, other
    schemes, shared suffixes, malformed names).
    """
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or len(text) > 2048 or any(c.isspace() for c in text):
        return None
    if "://" in text:
        parts = urlsplit(text)
        if parts.scheme.lower() not in ("http", "https"):
            return None
        host = parts.hostname
    else:
        host = urlsplit("http://" + text).hostname
    if not host:
        return None
    host = host.rstrip(".")
    try:
        return str(ipaddress.ip_address(host.strip("[]")))
    except ValueError:
        pass
    try:
        host = host.encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError):
        return None
    labels = host.split(".")
    if any(not label or len(label) > 63 or not set(label) <= _LABEL_CHARS
           or label.startswith("-") or label.endswith("-") for label in labels):
        return None
    if len(host) > 253:
        return None
    if len(labels) == 1 and host != "localhost":
        return None
    if host in SHARED_SUFFIXES:
        return None
    return host


def site_of(url: str) -> str | None:
    """The site of a web address (http or https only)."""
    if not isinstance(url, str) or "://" not in url:
        return None
    return normalize_site(url)


def _is_exact_only(site: str) -> bool:
    if site == "localhost":
        return True
    try:
        ipaddress.ip_address(site)
        return True
    except ValueError:
        return False


def covers(site: str, host: str) -> bool:
    """Whether a grant for ``site`` covers ``host`` (both already normalised)."""
    if host == site:
        return True
    if _is_exact_only(site) or _is_exact_only(host):
        return False
    return host.endswith("." + site)


class SiteGrants:
    """The grant list in ``state/browser/sites.json``: read freely, changed under a lock, written atomically."""

    def __init__(self, state_dir: Path) -> None:
        self.folder = Path(state_dir) / "browser"
        self.path = self.folder / "sites.json"

    def _read(self) -> dict[str, dict]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (FileNotFoundError, ValueError, OSError):
            return {}
        sites = data.get("sites") if isinstance(data, dict) else None
        if not isinstance(sites, dict):
            return {}
        out = {}
        for site, entry in sites.items():
            level = entry.get("level") if isinstance(entry, dict) else None
            if normalize_site(site) == site and level in LEVELS:
                out[site] = {"level": level, "granted_at": entry.get("granted_at")}
        return out

    def _write(self, sites: dict[str, dict]) -> None:
        self.folder.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"version": 1, "sites": sites}, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(tmp, self.path)

    def all(self) -> dict[str, str]:
        """Every granted site and its level."""
        return {site: entry["level"] for site, entry in sorted(self._read().items())}

    def level_for(self, url_or_site: str) -> str | None:
        """The level for a page address or site: the most specific grant that covers it, or None."""
        host = site_of(url_or_site) if "://" in str(url_or_site) else normalize_site(url_or_site)
        if host is None:
            return None
        best, best_len = None, -1
        for site, level in self.all().items():
            if covers(site, host) and len(site) > best_len:
                best, best_len = level, len(site)
        return best

    def allows(self, url_or_site: str, needed: str) -> bool:
        level = self.level_for(url_or_site)
        return level is not None and _RANK[level] >= _RANK[needed]

    def grant(self, site: str, level: str) -> str:
        """Record a grant (the approval card is the user's yes); returns the normalised site."""
        name = normalize_site(site)
        if name is None:
            raise ValueError("That isn't a single web site Atlas can be given.")
        if level not in LEVELS:
            raise ValueError("The level must be read or act.")
        with exclusive_lock(self.folder / "sites.lock"):
            sites = self._read()
            sites[name] = {"level": level, "granted_at": time.time()}
            self._write(sites)
        return name

    def revoke(self, site: str) -> bool:
        name = normalize_site(site)
        if name is None:
            return False
        with exclusive_lock(self.folder / "sites.lock"):
            sites = self._read()
            if sites.pop(name, None) is None:
                return False
            self._write(sites)
        return True
