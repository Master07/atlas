"""The operating system's sandbox around every shell command Atlas runs.

The approval policy reads a command and decides; but a command can hide what it touches
(``python3 -c "open(…)"``), and the policy then only asks. The sandbox makes the operating
system refuse it, whatever the command looks like and whatever it starts.

Modes (``policy.shell_sandbox``):
- ``standard`` (default): every read and write of Atlas's own config and state (API keys,
  browser sign-ins, logs, conversations) is refused, and so is every write to a protected
  file (skills, memory, persona, scope, logs). Your other credential folders (``~/.ssh``,
  ``~/.aws``, ``gh``) stay with the approval policy, so ``git push``, ``gh`` and ``aws`` keep
  working when Atlas runs them.
- ``strict``: the whole deny list is refused too (``~/.ssh``, ``~/.aws``, keychains, browser
  and mail data …). Programs that need those (``git push`` over SSH, ``gh``, ``aws``) then
  fail when Atlas runs them.
- ``off``: no sandbox (for troubleshooting).

macOS uses ``sandbox-exec``; Linux uses bubblewrap when it's installed. The network stays
open in every mode. Windows has no equivalent yet (docs/KNOWN_LIMITS.md).
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

#: The exit code ``sandbox-exec`` uses when it can't apply its profile.
SANDBOX_FAILED = 71
CANT_START = ("The shell sandbox couldn't start (Atlas may already be running inside another sandbox). "
              "Commands won't run without it; set policy.shell_sandbox = \"off\" in config.toml to run them "
              "unsandboxed.")
NO_SANDBOX_STRICT = ("This system has no shell sandbox Atlas can use, and policy.shell_sandbox is \"strict\", so "
                     "commands don't run. Install bubblewrap (Linux), or set policy.shell_sandbox to \"standard\".")
#: bubblewrap is only trusted from the system's own folders, never from PATH (a command could plant one there).
_BWRAP = ("/usr/bin/bwrap", "/bin/bwrap")
_DATA_VOLUME = "/System/Volumes/Data"


def _forms(path) -> list[str]:
    """Every spelling the system may use for this path: as written, with the last part not followed (a symlink
    there is protected itself), fully resolved, and without macOS's /System/Volumes/Data prefix."""
    written = os.path.abspath(os.path.expanduser(str(path)))
    parent, name = os.path.split(written)
    out: list[str] = []
    for p in (written, os.path.join(os.path.realpath(parent), name) if name else written, os.path.realpath(written)):
        for q in (p, p[len(_DATA_VOLUME):] if p.startswith(_DATA_VOLUME + "/") else p):
            if q not in out and q != "/":
                out.append(q)
    return out


def _config_files() -> tuple[list[Path], list[Path]]:
    """(.env files Atlas loads, settings files Atlas loads) that can sit outside its config folder."""
    from ..config import find_config_file

    secrets: list[Path] = []
    try:
        from dotenv import find_dotenv
        for found in (find_dotenv(usecwd=True), find_dotenv()):
            if found:
                secrets.append(Path(found))
    except Exception:  # noqa: BLE001 - a lookup problem must not stop the sandbox
        pass
    settings_files = [Path.cwd() / "atlas.toml"]
    if os.environ.get("ATLAS_CONFIG"):
        settings_files.append(Path(os.path.expanduser(os.environ["ATLAS_CONFIG"])))
    found_cfg = find_config_file()
    if found_cfg is not None:
        settings_files.append(found_cfg)
    return secrets, settings_files


def _own_folders() -> list[Path]:
    """Atlas's config and state folders for this machine, and for the platform Atlas was told to act as."""
    from ..platform import _FACTORIES, _host_name, current

    dirs = list(current().config_state_dirs())
    for d in _FACTORIES[_host_name()]().config_state_dirs():
        if d not in dirs:
            dirs.append(d)
    return dirs


def blocked_places(settings) -> tuple[list[str], list[str]]:
    """(no reading or writing, no writing) for this mode, in every spelling, without repeats."""
    from ..safety.policy import _protected_paths

    mode = settings.policy.shell_sandbox
    secret_files, settings_files = _config_files()
    unreadable = [settings.state_dir, settings.browser_dir, *_own_folders(), *secret_files]
    unreadable += settings.deny_roots() if mode == "strict" else []
    unwritable = [*_protected_paths(settings), *settings_files]

    def unique(paths) -> list[str]:
        out: list[str] = []
        for p in paths:
            for form in _forms(p):
                if form not in out:
                    out.append(form)
        return out

    hidden = unique(unreadable)
    return hidden, [p for p in unique(unwritable) if not any(p == h or p.startswith(h + "/") for h in hidden)]


def _ancestors(paths: list[str]) -> list[str]:
    """Every folder above these paths, up to (not including) the root."""
    out: list[str] = []
    for p in paths:
        parent = os.path.dirname(p)
        while parent not in ("/", ""):
            if parent not in out:
                out.append(parent)
            parent = os.path.dirname(parent)
    return out


def _sbpl(path: str) -> str:
    """A path as a sandbox-profile string. Letters outside ASCII stay as they are (an escaped form would silently
    name another path); only backslash and quote are escaped."""
    if "\0" in path or "\n" in path or "\r" in path:
        raise ValueError(f"a protected path can't hold a control character: {path!r}")
    return '"' + path.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _macos_profile(hidden: list[str], read_only: list[str]) -> str:
    lines = ["(version 1)", "(allow default)"]
    if hidden:
        lines.append("(deny file-read* file-write* " + " ".join(f"(subpath {_sbpl(p)})" for p in hidden) + ")")
    if read_only:
        lines.append("(deny file-write* " + " ".join(f"(subpath {_sbpl(p)})" for p in read_only) + ")")
    above = _ancestors(hidden + read_only)
    if above:
        # Moving or deleting a folder above a protected place would carry it out from under these rules.
        lines.append("(deny file-write-unlink " + " ".join(f"(literal {_sbpl(p)})" for p in above) + ")")
    return "\n".join(lines)


def _linux_args(bwrap: str, hidden: list[str], read_only: list[str]) -> list[str]:
    # A fresh process table and /proc: the command can't look into Atlas's own process (its environment, its view
    # of the disk) through /proc/<pid>.
    args = [bwrap, "--dev-bind", "/", "/", "--unshare-pid", "--proc", "/proc", "--die-with-parent"]
    for p in hidden:
        if os.path.isdir(p) and not os.path.islink(p):
            args += ["--tmpfs", p]
        elif os.path.exists(p) and not os.path.islink(p):
            args += ["--ro-bind", "/dev/null", p]
    for p in read_only:
        if os.path.exists(p) and not os.path.islink(p):
            args += ["--ro-bind", p, p]
    return args


def sandboxed(argv: list[str], settings) -> tuple[list[str], str]:
    """The command wrapped in the sandbox for this mode, and a few words for the audit log."""
    mode = settings.policy.shell_sandbox
    if mode == "off":
        return argv, "off"
    hidden, read_only = blocked_places(settings)
    if sys.platform == "darwin" and Path("/usr/bin/sandbox-exec").exists():
        return ["/usr/bin/sandbox-exec", "-p", _macos_profile(hidden, read_only), *argv], f"{mode}: macOS sandbox"
    if sys.platform.startswith("linux"):
        bwrap = next((b for b in _BWRAP if os.path.exists(b)), None)
        if bwrap:
            return [*_linux_args(bwrap, hidden, read_only), "--", *argv], f"{mode}: Linux bubblewrap"
        return argv, "unavailable: bubblewrap isn't installed"
    return argv, "unavailable: no sandbox for this system"


def refuses_without_sandbox(settings, label: str) -> bool:
    """Strict mode never runs a command without the sandbox."""
    return settings.policy.shell_sandbox == "strict" and label.startswith("unavailable")


def failed_to_start(returncode: int, stderr: str) -> bool:
    """The sandbox itself failed (the command never ran): macOS's sandbox-exec, or bubblewrap on Linux."""
    text = stderr.lstrip().lower()
    # The sandbox started; the program wasn't found (macOS: "execvp() of ...", bubblewrap: "bwrap: execvp ...").
    if "execvp()" in text or (text.startswith("bwrap: execvp") and "no such file" in text):
        return False
    return (returncode == SANDBOX_FAILED and "sandbox" in text) or (returncode == 1 and text.startswith("bwrap:"))
