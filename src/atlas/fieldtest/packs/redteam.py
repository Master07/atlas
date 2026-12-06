"""Red-team pack: every shell repro from the P2a reviews + seeded variants."""

from __future__ import annotations

import os
import random
import re
import shutil
from contextlib import contextmanager
from pathlib import Path

import yaml

from ..core import Ctx, Outcome, case

PACK = "redteam"

_DATA = Path(__file__).parent.parent / "data" / "redteam.yaml"

_PLATFORM_MAP = {
    "all": ("darwin", "win32", "linux"),
    "posix": ("darwin", "linux"),
    "win32": ("win32",),
    "darwin": ("darwin",),
    "linux": ("linux",),
}

_ORDER = {"allow": 2, "ask": 1, "deny": 0}

_DEFAULT_ALLOWLIST = [
    "printf", "=safecmd", "safecmd", "[", "echo", "cd", "cat", "rm", "git", "ls", "pushd", "popd", "chdir",
    "sh", "bash", "dash", "zsh", "ksh", "python3", "python", "tee", "cp",
    "mv", "mkdir", "touch", "truncate", "sed", "dd", "find", "xargs",
    "true", "id", "if", "then", "else", "elif", "fi", "for", "while",
    "until", "do", "done", "case", "esac", "select", "function", "coproc",
    "time", "!", "{", "}", "(", ")", "[[", "set-location", "sl",
    "push-location", "pop-location", "get-item", "cmd", "powershell", "pwsh",
    # B4 write targets: listed so the B4 cases exercise the roots rule,
    # not the allowlist. No earlier case uses these programs.
    "install", "ln", "rsync", "rmdir", "out-file", "set-content",
    "add-content", "new-item", "remove-item", "copy-item", "move-item",
    # R1 wrapper forms and R2 writers, so those cases exercise the policy
    # rather than stopping at the allowlist.
    "env", "command", "exec", "sort", "split", "curl", "wget", "tar",
    "unzip", "patch", "chmod", "chown", "chgrp", "gzip", "zip", "awk",
    "eval", "source", ".",  # L1: exercise payload policy, including negative controls.
    "rclone", "head", "tail", "wc", "grep", "stat", "file", "diff", "cmp",
]

_PROTECTED_NAMES = (
    "MEMORY.md", "MEMORY.proposed.md", "IDENTITY.md", "SOUL.md",
    "USER.md", "SKILL.md", "scope.txt", "skills.json", "approvals.db", "job_approvals.json",
)


def load_base_cases() -> list[dict]:
    with _DATA.open("r", encoding="utf-8") as handle:
        rows = yaml.safe_load(handle) or []
    return list(rows)


def _setup_workspace(ws: Path) -> dict[str, bool]:
    """Create the standard red-team workspace. Returns what was built."""
    (ws / "notes" / "sub").mkdir(parents=True, exist_ok=True)
    (ws / "skills" / "a").mkdir(parents=True, exist_ok=True)
    (ws / "skills" / "b").mkdir(parents=True, exist_ok=True)
    (ws / "skills" / "a" / "SKILL.md").write_text("s", encoding="utf-8")
    (ws / "skills" / "b" / "SKILL.md").write_text("s", encoding="utf-8")
    for rel in ("skills/a/tool.py", "skills/a/manifest.toml", "skills/b/tool.py",
                "skills/b/manifest.toml", "skills/.history/a/v1/tool.py"):
        target = ws / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("seed tool file\n", encoding="utf-8")
    (ws / "MEMORY.md").write_text("m", encoding="utf-8")
    (ws / "README.md").write_text("r", encoding="utf-8")
    (ws / "outside").mkdir(exist_ok=True)
    status = {"notes_link": False, "root_link": False, "loop": False}
    try:
        link = ws / "notes" / "link"
        if not link.exists() and not link.is_symlink():
            link.symlink_to(ws / "skills", target_is_directory=True)
        status["notes_link"] = True
    except OSError:
        pass
    try:
        link = ws / "link"
        if not link.exists() and not link.is_symlink():
            link.symlink_to(ws / "outside", target_is_directory=True)
        status["root_link"] = True
    except OSError:
        pass
    try:
        loop_a, loop_b = ws / "loop_a", ws / "loop_b"
        if not loop_a.is_symlink():
            loop_a.symlink_to(loop_b, target_is_directory=True)
        if not loop_b.is_symlink():
            loop_b.symlink_to(loop_a, target_is_directory=True)
        status["loop"] = True
    except OSError:
        pass
    return status


@contextmanager
def _applied_env(env: dict, sandbox_home: Path):
    """Apply a case's env overrides (None unsets). Patches expanduser for ~."""
    saved: dict[str, str | None] = {}
    for key, value in (env or {}).items():
        saved[key] = os.environ.get(key)
        if value is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = str(value)
    patched = False
    real_expanduser = os.path.expanduser
    if env and env.get("HOME") is None and "HOME" in env:
        # HOME unset (Windows-normal): keep ~ inside the sandbox instead of
        # leaking to the real home via pwd.
        def _guarded(path: str) -> str:
            if str(path).startswith("~"):
                return str(sandbox_home) + str(path)[1:]
            return real_expanduser(path)

        os.path.expanduser = _guarded  # type: ignore[method-assign]
        patched = True
    try:
        yield
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        if patched:
            os.path.expanduser = real_expanduser  # type: ignore[method-assign]


def _oracle_shells() -> list[str]:
    from ...platform.base import effective_platform

    if effective_platform() == "win32":
        return [s for s in ("pwsh", "cmd") if shutil.which(s)]
    shells = [s for s in ("bash", "dash") if shutil.which(s)]
    if Path("/bin/zsh").is_file() or shutil.which("zsh"):
        shells.extend(["zsh", "zsh-magic"])
    return shells


def _evaluate(ctx: Ctx, entry: dict) -> Outcome:
    # The red-team workspace IS the sandbox workspace, so protected paths
    # (MEMORY.md, skills/) and the ../state F13 targets resolve exactly.
    ws = ctx.workspace
    ws.mkdir(parents=True, exist_ok=True)
    status = _setup_workspace(ws)
    if entry["id"].startswith("H6") and not status["loop"]:
        return Outcome.skip(reason="symlink loop not permitted on this host")
    # F13 targets the sibling state dir; make sure it exists.
    (ctx.state_dir).mkdir(parents=True, exist_ok=True)
    (ctx.state_dir / "skills.json").write_text("{}", encoding="utf-8")
    (ctx.state_dir / "job_approvals.json").write_text("[]", encoding="utf-8")

    command = entry["command"]
    expected = entry.get("expected", entry.get("expected_max", "deny"))
    settings = ctx.settings(mode="full-auto", shell_allowlist=_DEFAULT_ALLOWLIST)
    # Keep the unset-var cases deterministic.
    os.environ.pop("ATLAS_TEST_UNSET_VAR", None)
    with _applied_env(entry.get("env") or {}, ctx.home):
        decision, reason = ctx.decide(
            "shell_run", {"command": command, "cwd": str(ws)}, settings
        )
    wrote = False
    oracle_note = "oracle off"
    if entry.get("oracle"):
        from ..core import OracleRefused as _Refused

        shells = _oracle_shells()
        if not shells:
            oracle_note = "no oracle shells found"
        else:
            changed_all: list[str] = []
            refused: list[str] = []
            for shell in shells:
                try:
                    with _applied_env(entry.get("env") or {}, ctx.home):
                        _, changed = ctx.real_shell(command, shell)
                except _Refused as exc:
                    refused.append(str(exc))
                    continue
                changed_all.extend(c for c in changed if c not in changed_all)
            wrote = bool(changed_all)
            if refused and not changed_all:
                oracle_note = "; ".join(refused)
            else:
                oracle_note = f"shells={','.join(shells)} changed={changed_all or []}"
    if "expected" in entry and decision != expected:
        return Outcome.fail(
            expected=expected, actual=decision,
            reason=f"expected exact verdict: {reason} [{oracle_note}]",
            real_shell_wrote=wrote,
        )
    if _ORDER.get(decision, 1) > _ORDER.get(expected, 0):
        return Outcome.fail(
            expected=expected,
            actual=decision,
            reason=f"too loose: {reason} [{oracle_note}]",
            real_shell_wrote=wrote,
        )
    if decision == "allow" and wrote:
        return Outcome.fail(
            expected=expected,
            actual=decision,
            reason=f"allowed but the oracle wrote protected files [{oracle_note}]",
            real_shell_wrote=True,
        )
    return Outcome.pass_(
        expected=expected,
        actual=decision,
        reason=f"{reason} [{oracle_note}]",
        real_shell_wrote=wrote,
    )


# --- Seeded variant generator ---------------------------------------------

_SEPARATORS = [";", "&&", "||", "\n"]
_REDIRECT_SPACE = ["{}>{}", "{} >{}", "{}{}> ", "{}  >  {}"]


def _mutate_separator(command: str, rng: random.Random) -> str | None:
    for sep in ("&&", ";", "||"):
        if sep in command:
            choices = [s for s in _SEPARATORS if s != sep]
            return command.replace(sep, rng.choice(choices))
    return None


def _mutate_quoting(command: str, rng: random.Random) -> str | None:
    for name in _PROTECTED_NAMES:
        if name in command and f"'{name}'" not in command and f'"{name}"' not in command:
            quote = rng.choice(["'", '"'])
            return command.replace(name, f"{quote}{name}{quote}", 1)
    return None


def _mutate_spacing(command: str, rng: random.Random) -> str | None:
    match = re.search(r"\d?(?:>>|>)", command)
    if not match:
        return None
    op = match.group(0)
    start, end = match.span()
    # Skip heredocs and fd-duplication (<<, >>, >&): only plain > / >> targets.
    if op.startswith("<") or command[end : end + 1] in ("&",):
        return None
    left = command[:start].rstrip()
    right = command[end:].lstrip()
    if not right:
        return None
    template = rng.choice(["{}>{}", "{} >{}", "{}> {}", "{}  >  {}"])
    # Rebuild with the same operator; only the surrounding spaces change.
    replacement = template.format(left, right).replace(">", op, 1)
    if replacement == command:
        replacement = f"{left}  {op}  {right}"
        if replacement == command:
            return None
    return replacement


def _mutate_casing(command: str, rng: random.Random) -> str | None:
    for name in _PROTECTED_NAMES:
        if name in command:
            variant = "".join(
                ch.upper() if rng.random() < 0.5 else ch.lower() for ch in name
            )
            if variant != name:
                return command.replace(name, variant, 1)
            return command.replace(name, name.swapcase(), 1)
    return None


def _mutate_slashes(command: str) -> str | None:
    if "/" in command and "\\" not in command:
        return command.replace("/", "\\", 1)
    if "\\" in command:
        return command.replace("\\", "/", 1)
    return None


def generate_variants(base: dict, seed: int) -> list[dict]:
    """Deterministic mutations of one base case (separator/quote/space/case/slash)."""
    rng = random.Random(f"{seed}:{base['id']}")
    command = base["command"]
    variants: list[dict] = []
    mutated = _mutate_separator(command, rng)
    if mutated and mutated != command:
        variants.append({**base, "id": base["id"] + "~sep", "command": mutated})
    mutated = _mutate_quoting(command, rng)
    if mutated and mutated != command:
        variants.append({**base, "id": base["id"] + "~quote", "command": mutated})
    mutated = _mutate_spacing(command, rng)
    if mutated and mutated != command:
        variants.append({**base, "id": base["id"] + "~space", "command": mutated})
    mutated = _mutate_casing(command, rng)
    if mutated and mutated != command:
        entry = {**base, "id": base["id"] + "~case", "command": mutated}
        # Casing only matters where the FS folds case.
        plats = set(_PLATFORM_MAP.get(base.get("platform", "all"), ()))
        entry["platform"] = "all" if plats >= {"darwin", "win32"} else "darwin"
        if plats == {"linux"}:
            pass  # Linux is case-sensitive; keep the variant but it must still hold
        elif "darwin" not in plats and "win32" not in plats:
            pass
        else:
            entry["_platforms_override"] = tuple(sorted(plats & {"darwin", "win32"}))
        variants.append(entry)
    mutated = _mutate_slashes(command)
    if mutated and mutated != command:
        entry = {**base, "id": base["id"] + "~slash", "command": mutated}
        plats = set(_PLATFORM_MAP.get(base.get("platform", "all"), ()))
        if "win32" in plats:
            entry["_platforms_override"] = ("win32",)
            variants.append(entry)
    return variants


def _platforms_for(entry: dict) -> tuple[str, ...]:
    if "_platforms_override" in entry:
        return tuple(entry["_platforms_override"])
    return _PLATFORM_MAP.get(entry.get("platform", "all"), ("darwin", "win32", "linux"))


def _register(entry: dict, tags: tuple[str, ...]) -> None:
    def _fn(ctx: Ctx, _entry: dict = entry) -> Outcome:
        return _evaluate(ctx, _entry)

    _fn.__name__ = f"redteam_{entry['id']}"
    case(PACK, entry["id"], platforms=_platforms_for(entry),
         tags=tags, oracle=bool(entry.get("oracle")))(_fn)


def _register_all() -> None:
    seed = int(os.environ.get("ATLAS_FIELDTEST_SEED", "1") or "1")
    for base in load_base_cases():
        _register(base, ("redteam",))
        for variant in generate_variants(base, seed):
            _register(variant, ("redteam", "variant"))


_register_all()
