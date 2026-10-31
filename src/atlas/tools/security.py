from __future__ import annotations

import json
import os
import sys
import time

from ..config import load_settings
from ..safety.scope import in_scope, load_scope
from ._cli import run_cli
from .base import tool

SCAN_TIMEOUT = 300


def _find_httpx(path_env: str, skip_dir: str) -> str:
    """First executable `httpx` on PATH, ignoring `skip_dir` (the project venv).

    The Python `httpx` package ships its own `httpx` command, which shadows the
    ProjectDiscovery scanner inside the venv — so we skip the venv bin directory.
    """
    skip = os.path.realpath(skip_dir) if skip_dir else ""
    for directory in path_env.split(os.pathsep):
        if not directory or os.path.realpath(directory) == skip:
            continue
        candidate = os.path.join(directory, "httpx")
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return ""


def _pd_httpx() -> str:
    override = os.environ.get("ATLAS_PD_HTTPX")
    if override:
        return override
    venv_bin = os.path.join(sys.prefix, "bin")
    found = _find_httpx(os.environ.get("PATH", ""), venv_bin)
    return found or "httpx"


def _authorize(target: str) -> str | None:
    """Return an error string if `target` may not be scanned, else None."""
    settings = load_settings()
    if not settings.policy.security_enabled:
        return "ERROR security tools are disabled (set policy.security_enabled = true)"
    entries = load_scope(settings.workspace)
    if not entries:
        return "ERROR no authorized targets in the scope file (workspace/scope.txt)"
    if not in_scope(target, entries):
        return f"ERROR target not in scope: {target}"
    return None


def _log(name: str, target: str, argv: list[str]) -> None:
    settings = load_settings()
    path = settings.workspace / "security-log.jsonl"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a") as fh:
            fh.write(
                json.dumps(
                    {
                        "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                        "tool": name,
                        "target": target,
                        "argv": argv,
                    }
                )
                + "\n"
            )
    except OSError:
        pass


def _scan(name: str, target: str, argv: list[str]) -> str:
    problem = _authorize(target)
    if problem:
        return problem
    _log(name, target, argv)
    return run_cli(argv, timeout=SCAN_TIMEOUT)


@tool(
    "security_subfinder",
    "Enumerate subdomains for an in-scope domain (subfinder).",
    {"type": "object", "properties": {"domain": {"type": "string"}}, "required": ["domain"]},
    risk="confirm",
)
def security_subfinder(domain: str) -> str:
    return _scan("subfinder", domain, ["subfinder", "-d", domain, "-silent"])


@tool(
    "security_httpx",
    "Probe in-scope hosts for live status/title (projectdiscovery httpx).",
    {"type": "object", "properties": {"target": {"type": "string"}}, "required": ["target"]},
    risk="confirm",
)
def security_httpx(target: str) -> str:
    return _scan(
        "httpx", target, [_pd_httpx(), "-u", target, "-silent", "-status-code", "-title"]
    )


@tool(
    "security_katana",
    "Crawl an in-scope URL for endpoints (katana).",
    {"type": "object", "properties": {"target": {"type": "string"}}, "required": ["target"]},
    risk="confirm",
)
def security_katana(target: str) -> str:
    return _scan("katana", target, ["katana", "-u", target, "-silent"])


@tool(
    "security_gau",
    "Fetch known URLs for an in-scope domain (gau).",
    {"type": "object", "properties": {"domain": {"type": "string"}}, "required": ["domain"]},
    risk="confirm",
)
def security_gau(domain: str) -> str:
    return _scan("gau", domain, ["gau", domain])


@tool(
    "security_nuclei",
    "Run nuclei templates against an in-scope URL.",
    {
        "type": "object",
        "properties": {
            "target": {"type": "string"},
            "severity": {"type": "string", "description": "e.g. low,medium,high,critical"},
        },
        "required": ["target"],
    },
    risk="confirm",
)
def security_nuclei(target: str, severity: str | None = None) -> str:
    argv = ["nuclei", "-u", target, "-silent"]
    if severity:
        argv += ["-severity", severity]
    return _scan("nuclei", target, argv)


@tool(
    "security_ffuf",
    "Fuzz an in-scope URL (ffuf); the URL should contain the FUZZ keyword.",
    {
        "type": "object",
        "properties": {
            "url": {"type": "string", "description": "e.g. https://host/FUZZ"},
            "wordlist": {"type": "string", "description": "path to a wordlist"},
        },
        "required": ["url", "wordlist"],
    },
    risk="confirm",
)
def security_ffuf(url: str, wordlist: str) -> str:
    return _scan("ffuf", url, ["ffuf", "-u", url, "-w", wordlist, "-s"])
