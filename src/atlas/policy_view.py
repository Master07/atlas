"""The policy described for people: plain groups over the exact lists.

Offers:
- :func:`short_path`: a path under the home folder written as ``~/…``; every
  other path exactly as given. Never rewrites a file name or value.
- :func:`policy_groups`: every allowed, denied and protected path in exactly
  one plain group, with the exact path kept beside its short display form.
- :func:`describe_policy`: the workspace, the sandbox sentence and the groups
  for the settings feed.

This module never changes a path, never drops an entry, and never puts a
place you added yourself into a built-in group.

Used by ``GET /api/policy`` (``interfaces/web_reads.py``). The sandbox sentence
comes from ``tools.shell_sandbox.status``, the same decision that wraps programs.

Rules: the feed names the workspace; grouping never hides an entry; a path
with ``_`` or ``.`` is shown exactly; paths under the home folder shorten to
``~/…`` and nowhere else.

Known limit: a sandbox that fails to start is only known when a program runs,
so this module cannot say so in advance.

Tests: ``tests/test_policy_view.py``.
"""
from __future__ import annotations

from pathlib import Path

KEYS = "Your keys and sign-ins"
BROWSER = "Browser data"
MAIL = "Mail, Messages, Calendar and Contacts"
OWN = "Atlas's own settings and records"
ADDED = "Places you added"

DENY_ORDER = (KEYS, BROWSER, MAIL, OWN, ADDED)

PROTECTED_LABELS = {
    "IDENTITY.md": "who Atlas is",
    "SOUL.md": "how Atlas speaks and behaves",
    "USER.md": "what Atlas knows about you",
    "MEMORY.md": "what Atlas remembers",
    "MEMORY.proposed.md": "a suggested memory update",
    "HEARTBEAT.md": "Atlas's regular check-in notes",
    "skills": "Atlas's skills folder",
    "approvals.db": "the unified approvals queue",
    "approvals.log": "the record of approvals",
    "audit.jsonl": "the activity log",
    "audit.jsonl.1": "the older activity log",
    "security-log.jsonl": "the security log",
    "jobs.log": "the record of scheduled jobs",
    "heartbeat.log": "the record of check-ins",
    "suspension.json": "whether Atlas is paused",
    "tasks.db": "background tasks",
    "lifecycle-blocked.json": "the count of blocked actions",
    "memory-never.json": "lines you asked never to suggest",
    "install.json": "this installation's identity and start date",
    "file-record.jsonl": "the record of files Atlas created or changed",
    "key-names.json": "the list of secret names stored in the keyring",
    "startup-record.jsonl": "the record of startup entries created by commands",
    "offboarding-pointer.json": "whether offboarding has started",
}

_KEYS_HINTS = ("/.ssh", "/.aws", "/.gnupg", "/.kube", "/.docker", "/.netrc",
               "/.git-credentials", "/.npmrc", "/.pypirc", "/.config/gh", "/.openclaw",
               "keychain", "credentials", "protect", "system32\\config", "system32/config")
_BROWSER_HINTS = ("google/chrome", "google\\chrome", "firefox", "mozilla", "arc",
                  "bravesoftware", "brave", "safari", "cookies", "chromium", "edge")
_MAIL_HINTS = ("messages", "/mail", "\\mail", "calendars", "calendar", "addressbook",
               "contacts", "outlook", "thunderbird")


def short_path(path: str | Path, home: Path | None = None) -> str:
    """``path`` with the home folder written as ``~``.

    Anything outside that folder is returned exactly as given. Never rewrites
    a file name, a ``_``, a ``.`` or any other character of the path itself.
    """
    text = str(path)
    base = str(home if home is not None else Path.home())
    if text == base:
        return "~"
    prefix = base.rstrip("/") + "/"
    if text.startswith(prefix):
        return "~/" + text[len(prefix):]
    win_prefix = base.rstrip("\\") + "\\"
    if text.startswith(win_prefix):
        return "~/" + text[len(win_prefix):].replace("\\", "/")
    return text


def _has(text: str, hints: tuple[str, ...]) -> bool:
    low = text.lower()
    return any(h in low for h in hints)


def _deny_title(path: str, user_paths: set[str], own_dirs: list[str], pack: set[str]) -> str:
    if path in user_paths:
        return ADDED
    if any(path == d or path.startswith(d.rstrip("/") + "/") or path.startswith(d.rstrip("\\") + "\\")
           for d in own_dirs):
        return OWN
    if _has(path, _KEYS_HINTS):
        return KEYS
    if _has(path, _BROWSER_HINTS):
        return BROWSER
    if _has(path, _MAIL_HINTS):
        return MAIL
    if path in pack:
        return KEYS
    return ADDED


def _entry(path: str, home: Path | None, label: str = "") -> dict:
    return {"path": path, "display": short_path(path, home), "label": label}


def _group(title: str, entries: list[dict]) -> dict:
    return {"title": title, "count": len(entries), "entries": entries}


def policy_groups(settings, home: Path | None = None) -> dict:
    """Every allowed, denied and protected path in exactly one plain group.

    Counts equal their entries. A path from ``policy.deny_paths`` (added by
    you) is always under "Places you added", even when it looks like a
    built-in one. Protected entries carry a short plain label each.
    Refuses to drop a path or to put one path in two groups. Never rewrites
    the path text, and never treats a place you added as a built-in group.
    """
    from .platform import current
    from .safety.policy import protected_paths

    home = home if home is not None else Path.home()
    allowed = [str(p) for p in settings.allowed_roots()]
    denied = [str(p) for p in settings.deny_roots()]
    protected = [str(p) for p in protected_paths(settings)]
    user_paths = {str(Path(p).expanduser()) for p in settings.policy.deny_paths}
    # The stored user paths and the effective ones share the expanded spelling.
    user_paths |= {str(p) for p in settings.policy.deny_paths}
    try:
        pack = {str(Path(p).expanduser()) for p in current().default_deny_paths()}
    except Exception:  # noqa: BLE001 - grouping must still cover every entry
        pack = set()
    own_dirs = [str(settings.state_dir), str(settings.browser_dir), str(settings.records_root)]
    try:
        own_dirs += [str(d) for d in current().config_state_dirs()]
    except Exception:  # noqa: BLE001
        pass

    denied_groups: list[dict] = []
    for title in DENY_ORDER:
        entries = [_entry(p, home) for p in denied if _deny_title(p, user_paths, own_dirs, pack) == title]
        if entries:
            denied_groups.append(_group(title, entries))
    protected_entries = [
        _entry(p, home, PROTECTED_LABELS.get(Path(p).name, "a file Atlas protects"))
        for p in protected
    ]
    return {
        "allowed": [_group("Folders Atlas may work in", [_entry(p, home) for p in allowed])] if allowed else [],
        "denied": denied_groups,
        "protected": [_group("Atlas's protected files", protected_entries)] if protected_entries else [],
    }


def describe_policy(settings, home: Path | None = None) -> dict:
    """The settings feed additions: workspace, sandbox and the plain groups.

    The workspace is the resolved folder, not a label. The sandbox sentence
    is ``status()``'s sentence, so it cannot claim a sandbox the wrapper does
    not apply. Never omits a path that ``policy_groups`` would list.
    """
    from .tools.shell_sandbox import status

    return {
        "workspace": str(settings.workspace),
        "workspace_display": short_path(str(settings.workspace), home),
        "sandbox": dict(status(settings)),
        "groups": policy_groups(settings, home=home),
    }
