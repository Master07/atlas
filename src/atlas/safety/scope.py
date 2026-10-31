from __future__ import annotations

import ipaddress
from pathlib import Path

SCOPE_FILENAME = "scope.txt"


def scope_file(workspace: Path) -> Path:
    return Path(workspace) / SCOPE_FILENAME


def load_scope(workspace: Path) -> list[str]:
    """Authorized targets from workspace/scope.txt — one per line, '#' comments."""
    path = scope_file(workspace)
    if not path.exists():
        return []
    entries: list[str] = []
    for line in path.read_text().splitlines():
        line = line.split("#", 1)[0].strip().lower()
        if line:
            entries.append(line)
    return entries


def host_of(target: str) -> str:
    """Extract the host from a URL / host:port / bare host or IP."""
    text = (target or "").strip().lower()
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("/", 1)[0]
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
