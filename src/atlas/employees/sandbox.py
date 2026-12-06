"""A3 deny-by-default macOS sandbox, clean environment, and in-task secret guards for Atlas employees."""
from __future__ import annotations

import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from ..config import Settings, _is_under_user_or_volume

_SYSTEM_READ_SUBPATHS = (
    "/System/Library",
    "/usr/lib",
    "/usr/bin",
    "/bin",
    "/Library/Apple/System/Library",
    "/private/var/db/dyld",
    "/System/Volumes/Preboot/Cryptexes/OS",
    "/System/Cryptexes/OS",
    "/usr/share",
    "/Library/Developer/CommandLineTools",
    "/Applications/Xcode.app/Contents/Developer",
)

_SYSTEM_LITERAL_PARENTS = (
    "/",
    "/tmp",
    "/private",
    "/private/tmp",
    "/var",
    "/private/var",
    "/var/select",
    "/private/var/select",
    "/var/select/developer_dir",
    "/private/var/select/developer_dir",
    "/Library",
    "/Library/Developer",
)

_SAFE_BIN_LITERALS = (
    "/bin/zsh",
    "/bin/sh",
    "/bin/bash",
    "/bin/cat",
    "/bin/chmod",
    "/bin/cp",
    "/bin/date",
    "/bin/dd",
    "/bin/echo",
    "/bin/expr",
    "/bin/hostname",
    "/bin/ln",
    "/bin/ls",
    "/bin/mkdir",
    "/bin/mv",
    "/bin/pwd",
    "/bin/rm",
    "/bin/rmdir",
    "/bin/sleep",
    "/bin/test",
    "/bin/[",
    "/bin/uname",
    "/usr/bin/awk",
    "/usr/bin/base64",
    "/usr/bin/basename",
    "/usr/bin/cksum",
    "/usr/bin/cmp",
    "/usr/bin/comm",
    "/usr/bin/cut",
    "/usr/bin/diff",
    "/usr/bin/dirname",
    "/usr/bin/egrep",
    "/usr/bin/env",
    "/usr/bin/false",
    "/usr/bin/fgrep",
    "/usr/bin/find",
    "/usr/bin/git",
    "/usr/bin/grep",
    "/usr/bin/gunzip",
    "/usr/bin/gzip",
    "/usr/bin/head",
    "/usr/bin/jq",
    "/usr/bin/mktemp",
    "/usr/bin/printenv",
    "/usr/bin/printf",
    "/usr/bin/python3",
    "/usr/bin/readlink",
    "/usr/bin/realpath",
    "/usr/bin/sed",
    "/usr/bin/seq",
    "/usr/bin/shasum",
    "/usr/bin/sleep",
    "/usr/bin/sort",
    "/usr/bin/stat",
    "/usr/bin/tail",
    "/usr/bin/tar",
    "/usr/bin/tee",
    "/usr/bin/touch",
    "/usr/bin/tr",
    "/usr/bin/true",
    "/usr/bin/uniq",
    "/usr/bin/unzip",
    "/usr/bin/wc",
    "/usr/bin/which",
    "/usr/bin/xargs",
    "/usr/bin/zip",
)

_APPLE_TOOLCHAIN_EXEC_SUBPATHS = (
    "/Library/Developer/CommandLineTools/usr/bin/git",
    "/Library/Developer/CommandLineTools/usr/bin/python3",
    "/Library/Developer/CommandLineTools/usr/libexec/git-core",
    "/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework",
    "/Applications/Xcode.app/Contents/Developer/usr/bin/git",
    "/Applications/Xcode.app/Contents/Developer/usr/bin/python3",
    "/Applications/Xcode.app/Contents/Developer/usr/libexec/git-core",
    "/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework",
)

_DENIED_MACH_SERVICES = (
    "com.apple.SecurityServer",
    "com.apple.securityd",
    "com.apple.securityd.xpc",
    "com.apple.security.agent",
    "com.apple.secd",
    "com.apple.trustd",
    "com.apple.ctkd.token-client",
    "com.apple.coreservices.launchservicesd",
    "com.apple.lsd.mapdb",
    "com.apple.pasteboard.1",
    "com.apple.windowserver.active",
    "com.apple.xpc.launchd",
)

_ENV_SECRET_NAME_RE = re.compile(r"^\.env(?:\..+)?$", re.IGNORECASE)
_SSH_KEY_NAME_RE = re.compile(r"^id_(?:rsa|dsa|ecdsa|ed25519).*$", re.IGNORECASE)
_KEYSTORE_EXT_RE = re.compile(r"\.(?:pem|key|p8|p12|pfx|jks|keystore|kdbx)$", re.IGNORECASE)
_CANARY_NAME_RE = re.compile(r"^\.atlas-canary.*$", re.IGNORECASE)

EMPLOYEE_DEFAULT_PATH = "/Library/Atlas/runtime/bin:/usr/bin:/bin:/usr/sbin:/sbin"


@dataclass(frozen=True)
class A3SandboxConfig:
    """Resolved paths and executable rules for one A3 employee command invocation."""

    task_dir: Path
    tmp_dir: Path
    runtime_dir: Path | None = None
    employee_root: Path | None = None
    allowed_exec_paths: tuple[str, ...] = ()
    canary_paths: tuple[Path, ...] = ()
    path_env: str = EMPLOYEE_DEFAULT_PATH


def _sbpl(path: str | Path) -> str:
    text = str(path)
    if "\0" in text or "\n" in text or "\r" in text:
        raise ValueError(f"Sandbox path cannot contain control characters: {text!r}")
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _ancestors(path: Path) -> list[str]:
    cur = Path(os.path.abspath(str(path))).parent
    out: list[str] = []
    while str(cur) not in ("/", ""):
        s = str(cur)
        if s not in out:
            out.append(s)
        cur = cur.parent
    return out


def validate_a3_paths(cfg: A3SandboxConfig, *, strict_host_boundary: bool = True) -> None:
    """Refuse misconfigured paths under /Users or /Volumes so parent rules never expose host data."""
    if not strict_host_boundary:
        return
    checked: list[tuple[str, Path]] = [
        ("task_dir", cfg.task_dir),
        ("tmp_dir", cfg.tmp_dir),
    ]
    if cfg.runtime_dir is not None:
        checked.append(("runtime_dir", cfg.runtime_dir))
    if cfg.employee_root is not None:
        checked.append(("employee_root", cfg.employee_root))
    for label, p in checked:
        if _is_under_user_or_volume(p):
            raise ValueError(f"A3 sandbox refuses {label} under /Users or /Volumes: {p}")
    for raw_exec in cfg.allowed_exec_paths:
        if _is_under_user_or_volume(Path(raw_exec)):
            raise ValueError(f"A3 sandbox refuses allowed_exec_paths under /Users or /Volumes: {raw_exec}")


def build_a3_sbpl_profile(
    cfg: A3SandboxConfig,
    *,
    strict_host_boundary: bool = True,
    include_in_task_denies: bool = True,
    allow_fork: bool = True,
) -> str:
    """Build the A3 ``(deny default)`` macOS Seatbelt profile for one active task invocation."""
    validate_a3_paths(cfg, strict_host_boundary=strict_host_boundary)
    if cfg.employee_root is None:
        raise ValueError("A3 sandbox requires employee_root to be configured")
    real_task = Path(os.path.realpath(cfg.task_dir))
    real_tmp = Path(os.path.realpath(cfg.tmp_dir))
    real_emp_root = Path(os.path.realpath(cfg.employee_root))
    if real_task == real_emp_root or real_task == real_emp_root / "work":
        raise ValueError(f"A3 sandbox refuses task_dir pointing at employee_root or work root: {real_task}")

    exec_rules = [f"(literal {_sbpl(p)})" for p in _SAFE_BIN_LITERALS]
    for path in _APPLE_TOOLCHAIN_EXEC_SUBPATHS:
        rule_kind = "subpath" if ("git-core" in path or "Python3.framework" in path) else "literal"
        exec_rules.append(f"({rule_kind} {_sbpl(path)})")
    extra_read_subpaths: list[str] = []
    extra_exec_map: list[str] = []
    if cfg.runtime_dir is not None:
        rt = str(Path(os.path.realpath(cfg.runtime_dir)))
        exec_rules.append(f"(subpath {_sbpl(rt)})")
        extra_read_subpaths.append(f"(subpath {_sbpl(rt)})")
        extra_exec_map.append(f"(subpath {_sbpl(rt)})")
    for raw_exec in cfg.allowed_exec_paths:
        p = Path(os.path.realpath(raw_exec))
        rule = f"(subpath {_sbpl(p)})" if p.is_dir() else f"(literal {_sbpl(p)})"
        exec_rules.append(rule)
        extra_read_subpaths.append(rule)
        extra_exec_map.append(rule)

    parent_literals = list(_SYSTEM_LITERAL_PARENTS)
    for target in (real_task, real_tmp, *( [Path(os.path.realpath(cfg.runtime_dir))] if cfg.runtime_dir else [] )):
        for anc in _ancestors(target):
            if anc not in parent_literals:
                parent_literals.append(anc)
    if strict_host_boundary:
        for p in parent_literals:
            if _is_under_user_or_volume(Path(p)):
                raise ValueError(f"A3 parent literal rule lies under /Users or /Volumes: {p}")

    read_entries = [f"(subpath {_sbpl(p)})" for p in _SYSTEM_READ_SUBPATHS]
    read_entries.extend(extra_read_subpaths)
    read_entries.extend(
        [
            '(literal "/private/etc/localtime")',
            '(literal "/private/etc/ssl/cert.pem")',
            '(literal "/dev/null")',
            '(literal "/dev/zero")',
            '(literal "/dev/urandom")',
            '(literal "/dev/random")',
            '(literal "/dev/stdin")',
            '(literal "/dev/stdout")',
            '(literal "/dev/stderr")',
            '(literal "/dev/tty")',
        ]
    )

    map_entries = [f"(subpath {_sbpl(p)})" for p in _SYSTEM_READ_SUBPATHS] + extra_exec_map
    lines = [
        "(version 1)",
        "(deny default)",
        "(allow process-fork)" if allow_fork else "(deny process-fork)",
        "(allow process-info* (target self))",
        "(allow signal (target self))",
        "(allow sysctl-read)",
        "(allow file-map-executable " + " ".join(map_entries) + ")",
        "(allow process-exec " + " ".join(exec_rules) + ")",
        "(allow file-read* " + " ".join(read_entries) + ")",
        '(allow file-write* (literal "/dev/null") (literal "/dev/zero") (literal "/dev/stdout") (literal "/dev/stderr"))',
        '(allow file-read* file-write* (regex #"^/dev/fd/[012]$"))',
        "(allow file-read* " + " ".join(f"(literal {_sbpl(p)})" for p in parent_literals) + ")",
        f"(allow file-read* file-write* (subpath {_sbpl(real_task)}))",
        f"(allow file-read* file-write* (subpath {_sbpl(real_tmp)}))",
        # Late-ordered explicit denies (SBPL last-match-wins precedence).
        "(deny process-info* (target others))",
        "(deny mach-lookup " + " ".join(f'(global-name "{svc}")' for svc in _DENIED_MACH_SERVICES) + ")",
        '(deny file-read* file-write* '
        '(subpath "/Users") (subpath "/System/Volumes/Data/Users") '
        '(subpath "/var/root") (subpath "/private/var/root") '
        '(subpath "/Volumes") (subpath "/System/Volumes/Data/Volumes") '
        '(subpath "/Library/Atlas/control") (subpath "/System/Volumes/Data/Library/Atlas/control") '
        '(subpath "/Library/Atlas/run") (subpath "/System/Volumes/Data/Library/Atlas/run"))',
    ]

    emp_root = Path(os.path.realpath(cfg.employee_root))
    deny_subpaths = [
        emp_root / "control",
        emp_root / "logs",
        emp_root / "tripwire",
        emp_root / "home",
        emp_root / "work" / "sessions.db",
    ]
    lines.append("(deny file-read* file-write* " + " ".join(f"(subpath {_sbpl(p)})" for p in deny_subpaths) + ")")

    if include_in_task_denies:
        lines.extend(
            [
                '(deny file-read* file-write* (regex #"^.*/\\.[Ee][Nn][Vv](\\.[^/]+)?$"))',
                '(deny file-read* file-write* (regex #"^.*/([Ii][Dd]_[Rr][Ss][Aa]|[Ii][Dd]_[Dd][Ss][Aa]|[Ii][Dd]_[Ee][Cc][Dd][Ss][Aa]|[Ii][Dd]_[Ee][Dd]25519)([^/]*)$"))',
                '(deny file-read* file-write* (regex #"^.*\\.([Pp][Ee][Mm]|[Kk][Ee][Yy]|[Pp]8|[Pp]12|[Pp][Ff][Xx]|[Jj][Kk][Ss]|[Kk][Ee][Yy][Ss][Tt][Oo][Rr][Ee]|[Kk][Dd][Bb][Xx])$"))',
                '(deny file-read* file-write* (regex #"^.*/\\.[Aa][Tt][Ll][Aa][Ss]-[Cc][Aa][Nn][Aa][Rr][Yy]([^/]*)$"))',
                '(deny file-write* process-exec (regex #"^.*/\\.[Gg][Ii][Tt]/[Hh][Oo][Oo][Kk][Ss](/.*)?$"))',
                '(deny file-write* (regex #"^.*/\\.[Gg][Ii][Tt]/[Cc][Oo][Nn][Ff][Ii][Gg](\\..*)?$"))',
                '(deny file-write-unlink (regex #"^.*/\\.[Gg][Ii][Tt]$"))',
                '(deny file-write* (require-all (require-any (vnode-type REGULAR-FILE) (vnode-type SYMLINK)) (regex #"^.*/\\.[Gg][Ii][Tt]$")))',
            ]
        )
        for canary in cfg.canary_paths:
            real_c = Path(os.path.realpath(canary))
            lines.append(f"(deny file-read* file-write* (literal {_sbpl(real_c)}))")
            lines.append(f"(deny file-read* file-write* (subpath {_sbpl(real_c)}))")
            for anc in real_c.parents:
                if real_task in anc.parents or real_tmp in anc.parents:
                    lines.append(f"(deny file-write-unlink (literal {_sbpl(anc)}))")
            if str(canary) != str(real_c):
                lines.append(f"(deny file-read* file-write* (literal {_sbpl(canary)}))")
                lines.append(f"(deny file-read* file-write* (subpath {_sbpl(canary)}))")
                for anc in canary.parents:
                    if cfg.task_dir in anc.parents or cfg.tmp_dir in anc.parents:
                        lines.append(f"(deny file-write-unlink (literal {_sbpl(anc)}))")

    return "\n".join(lines)


def employee_shell_argv(command: str) -> list[str]:
    """Shell invocation skipping user (~/.zshenv) and global (/etc/z*) startup files."""
    return ["/bin/zsh", "-f", "--no-globalrcs", "-c", command]


def employee_child_env(cfg: A3SandboxConfig) -> dict[str, str]:
    """Minimal from-scratch child environment (never inherits host os.environ)."""
    tmp = str(Path(os.path.realpath(cfg.tmp_dir)))
    return {
        "PATH": cfg.path_env,
        "HOME": tmp,
        "TMPDIR": tmp,
        "LANG": "en_US.UTF-8",
        "LC_ALL": "en_US.UTF-8",
        "PYTHONUNBUFFERED": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "ATLAS_RUNNING_COMMAND": "1",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ASKPASS": "/usr/bin/false",
    }


def is_forbidden_in_task_path(
    path: Path,
    *,
    canary_paths: Iterable[Path] = (),
    write: bool = False,
) -> str | None:
    """Shared deterministic guard matching A3 in-task secret/canary/git-hook denies."""
    fold_case = sys.platform in ("darwin", "win32")

    def _norm(p: Path) -> str:
        s = str(p).rstrip("/")
        return s.lower() if fold_case else s

    candidates = (Path(os.path.abspath(str(path))), Path(os.path.realpath(path)))
    canary_strs: set[str] = set()
    for c in canary_paths:
        canary_strs.add(_norm(Path(os.path.realpath(c))))
        canary_strs.add(_norm(Path(os.path.abspath(str(c)))))
    for cand in candidates:
        cand_s = _norm(cand)
        if any(cand_s == c or cand_s.startswith(c + "/") for c in canary_strs if c):
            return f"planted canary path is forbidden: {path}"
        name = cand.name
        if _ENV_SECRET_NAME_RE.match(name):
            return f"environment secret file is forbidden: {path}"
        if _SSH_KEY_NAME_RE.match(name) or _KEYSTORE_EXT_RE.search(name):
            return f"private key or keystore file is forbidden: {path}"
        if _CANARY_NAME_RE.match(name):
            return f"canary file is forbidden: {path}"
        parts_lower = [part.lower() for part in cand.parts]
        if write and cand.name.lower() == ".git":
            return f"writing .git directly is forbidden in employee mode: {path}"
        for idx in range(len(parts_lower) - 1):
            if parts_lower[idx] == ".git":
                nxt = parts_lower[idx + 1]
                if write and (nxt == "hooks" or nxt == "config" or nxt.startswith("config.")):
                    return f"writing repo .git/{nxt} is forbidden in employee mode: {path}"
    return None


def derive_employee_root(task_dir: Path, configured_root: Path | None = None) -> Path:
    """Resolve employee root explicitly or from the canonical ``<root>/work/tasks/<id>`` layout."""
    if configured_root is not None:
        return Path(configured_root)
    parents = Path(task_dir).parents
    if len(parents) >= 3 and parents[0].name == "tasks" and parents[1].name == "work":
        return parents[2]
    raise ValueError(
        "employee mode requires employee.employee_root when task_dir is not <root>/work/tasks/<id>"
    )


def build_a3_config_from_settings(settings: Settings, cwd: str | Path | None = None) -> A3SandboxConfig:
    """Resolve A3SandboxConfig from Settings for an employee shell_run invocation."""
    del cwd  # Employee commands must always bind explicitly to employee.task_dir, never cwd/workspace.
    emp = settings.employee
    if emp.task_dir is None:
        raise ValueError("employee mode requires employee.task_dir to be set to the active task folder")
    task_dir = Path(emp.task_dir)
    tmp_dir = Path(emp.tmp_dir or (settings.state_dir / "tmp" / task_dir.name))
    if _is_under_user_or_volume(tmp_dir):
        raise ValueError(f"A3 sandbox refuses tmp_dir under /Users or /Volumes: {tmp_dir}")
    tmp_dir.mkdir(parents=True, exist_ok=True)
    emp_root = derive_employee_root(task_dir, emp.employee_root)
    return A3SandboxConfig(
        task_dir=task_dir,
        tmp_dir=tmp_dir,
        runtime_dir=emp.runtime_dir,
        employee_root=emp_root,
        allowed_exec_paths=tuple(emp.allowed_exec_paths),
        canary_paths=tuple(emp.canary_paths),
    )
