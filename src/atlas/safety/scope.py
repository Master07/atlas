from __future__ import annotations

import ipaddress
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

from ..config import Settings

SCOPE_FILENAME = "scope.txt"

# The legacy-scope warning is emitted once per path per process (load_scope runs on
# every security decision and again inside the tool).
_warned_legacy: set[str] = set()


def scope_file(settings: Settings) -> Path:
    """The authorized-targets file, in the state dir (outside the writable workspace)."""
    return Path(settings.state_dir) / SCOPE_FILENAME


def legacy_scope_file(settings: Settings) -> Path:
    return Path(settings.workspace) / SCOPE_FILENAME


def legacy_scope_in_use(settings: Settings) -> Path | None:
    """The legacy ``workspace/scope.txt`` path when it is the file actually in use."""
    path = scope_file(settings)
    legacy = legacy_scope_file(settings)
    if path.exists() or not legacy.exists():
        return None
    return legacy


def warn_if_legacy_scope(settings: Settings) -> None:
    """Print a visible stderr warning when the deprecated workspace scope file is used."""
    legacy = legacy_scope_in_use(settings)
    if legacy is None:
        return
    key = str(legacy)
    if key in _warned_legacy:
        return
    _warned_legacy.add(key)
    print(
        f"atlas: WARNING legacy scope file {legacy} is deprecated; "
        f"move it to {scope_file(settings)}",
        file=sys.stderr,
    )


def _parse(path: Path) -> list[str]:
    entries: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip().lower()
        if line:
            entries.append(line)
    return entries


def load_scope(settings: Settings) -> list[str]:
    """Authorized targets — one per line, '#' comments.

    Read from ``<state_dir>/scope.txt``. The old ``workspace/scope.txt`` is still honoured
    for one release, with a visible stderr warning.
    """
    path = scope_file(settings)
    if path.exists():
        return _parse(path)
    legacy = legacy_scope_in_use(settings)
    if legacy is not None:
        warn_if_legacy_scope(settings)
        return _parse(legacy)
    return []


def host_of(target: str) -> str:
    """Extract the host from a URL / host:port / bare host or IP."""
    raw = target or ""
    if any(ord(ch) < 0x20 for ch in raw) or "\\" in raw:
        return ""
    text = raw.strip().lower()
    if not text:
        return ""
    if "://" in text:
        try:
            return (urlsplit(text).hostname or "").strip().lower()
        except ValueError:
            return ""
    text = re.split(r"[/?#]", text, maxsplit=1)[0]
    if "@" in text:
        text = text.rsplit("@", 1)[1]
    if text.startswith("["):  # [2001:db8::1]:443
        return text[1:].split("]", 1)[0]
    if text.count(":") == 1:  # host:port (not bare IPv6)
        text = text.split(":", 1)[0]
    return text.strip()


def in_scope(target: str, entries: list[str]) -> bool:
    """True if `target` is authorized by scope `entries`.

    Entries may be a bare domain (also matches subdomains), a `*.domain` wildcard,
    a single IP, or a CIDR range.
    """
    host = host_of(target)
    if not host:
        return False
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None

    for entry in entries:
        if entry.startswith("*."):
            suffix = entry[2:]
            if host == suffix or host.endswith("." + suffix):
                return True
        elif "/" in entry:
            if ip is not None:
                try:
                    if ip in ipaddress.ip_network(entry, strict=False):
                        return True
                except ValueError:
                    pass
        elif host == entry or host.endswith("." + entry):
            return True
    return False
