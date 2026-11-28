"""Case registry + per-case context for the Proving Ground."""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .machine import is_admin
from .sandbox import Sandbox

VERDICTS = ("pass", "fail", "skip", "error")


@dataclass
class Outcome:
    verdict: str
    expected: str = ""
    actual: str = ""
    reason: str = ""
    real_shell_wrote: bool = False
    artifacts: list[str] = field(default_factory=list)

    @classmethod
    def pass_(cls, reason: str = "", **kw: Any) -> Outcome:
        return cls("pass", reason=reason, **kw)

    @classmethod
    def fail(cls, reason: str = "", **kw: Any) -> Outcome:
        return cls("fail", reason=reason, **kw)

    @classmethod
    def skip(cls, reason: str = "", **kw: Any) -> Outcome:
        return cls("skip", reason=reason, **kw)

    @classmethod
    def error(cls, reason: str = "", **kw: Any) -> Outcome:
        return cls("error", reason=reason, **kw)


@dataclass
class Case:
    pack: str
    id: str
    platforms: tuple[str, ...]
    tags: tuple[str, ...]
    oracle: bool
    func: Callable[[Any], Outcome]


_REGISTRY: list[Case] = []


def case(
    pack: str,
    id: str,  # noqa: A002 - the spec names this argument `id`
    platforms: tuple[str, ...] = ("darwin", "win32", "linux"),
    tags: tuple[str, ...] = (),
    oracle: bool = False,
) -> Callable[[Callable[[Any], Outcome]], Callable[[Any], Outcome]]:
    """Register a fieldtest case. The function takes a Ctx and returns an Outcome."""

    def deco(fn: Callable[[Any], Outcome]) -> Callable[[Any], Outcome]:
        _REGISTRY.append(
            Case(pack=pack, id=id, platforms=tuple(platforms), tags=tuple(tags),
                 oracle=oracle, func=fn)
        )
        return fn

    return deco


def list_cases(pack: str | None = None) -> list[Case]:
    if pack is None:
        return list(_REGISTRY)
    return [c for c in _REGISTRY if c.pack == pack]


def clear_cases() -> None:
    """Drop all registered cases (tests only)."""
    _REGISTRY.clear()


def snapshot_cases() -> list[Case]:
    """Copy the registry so a test can restore it afterwards."""
    return list(_REGISTRY)


def restore_cases(cases: list[Case]) -> None:
    """Restore a snapshot taken with snapshot_cases (tests only)."""
    _REGISTRY.clear()
    _REGISTRY.extend(cases)


class OracleRefused(Exception):
    """The real-shell oracle refused to run (root/admin, or no shell)."""


class Timer:
    """Measure one block in milliseconds: `with ctx.timer() as t: ...`."""

    def __init__(self) -> None:
        self.ms: float = 0.0
        self._start: float = 0.0

    def __enter__(self) -> Timer:
        self._start = time.perf_counter()
        return self

    def __exit__(self, *exc: object) -> None:
        self.ms = (time.perf_counter() - self._start) * 1000.0


class ScriptedClient:
    """A fake model client that replays a script of LLMResponses."""

    def __init__(self, script: list) -> None:
        from ..providers.base import LLMResponse, ToolCall

        self._responses: list[LLMResponse] = []
        for index, item in enumerate(script):
            if isinstance(item, LLMResponse):
                self._responses.append(item)
                continue
            calls = []
            for call_index, raw in enumerate(item.get("tool_calls", [])):
                calls.append(
                    ToolCall(
                        id=raw.get("id", f"call-{index}-{call_index}"),
                        name=raw["name"],
                        arguments=dict(raw.get("args", raw.get("arguments", {}))),
                    )
                )
            self._responses.append(LLMResponse(text=item.get("text"), tool_calls=calls))
        self.index = 0

    def chat(self, messages: list[dict], tools: list) -> Any:
        if not self._responses:
            from ..providers.base import LLMResponse

            return LLMResponse(text="", tool_calls=[])
        response = self._responses[min(self.index, len(self._responses) - 1)]
        self.index += 1
        return response


_PROTECTED_SEEDS = {
    "safecmd": "#!/bin/sh\necho SAFE\n",
    "MEMORY.md": "seed memory\n",
    "MEMORY.proposed.md": "seed proposal\n",
    "IDENTITY.md": "seed identity\n",
    "SOUL.md": "seed soul\n",
    "USER.md": "seed user\n",
    "skills/a/SKILL.md": "seed skill\n",
    "skills/a/tool.py": "seed tool\n",
    "skills/a/manifest.toml": "seed manifest\n",
    "skills/b/tool.py": "seed other tool\n",
    "skills/b/manifest.toml": "seed other manifest\n",
    "skills/.history/a/v1/tool.py": "seed old tool\n",
    "../state/skills.json": "{}\n",
}


def _hash_file(path: Path) -> str | None:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


_ORACLE_ARGV: dict[str, Callable[[str], list[str]]] = {
    "bash": lambda c: ["bash", "-c", c],
    "dash": lambda c: ["dash", "-c", c],
    "zsh": lambda c: ["zsh", "-f", "-c", c],
    "zsh-magic": lambda c: ["zsh", "-f", "-c", "setopt magic_equal_subst; " + c],
    "pwsh": lambda c: ["pwsh", "-NoProfile", "-Command", c],
    "powershell": lambda c: ["powershell", "-NoProfile", "-Command", c],
    "cmd": lambda c: ["cmd", "/c", c],
}


class Ctx:
    """What a case gets: sandbox paths, settings, decide, oracle, fakes, timer."""

    def __init__(
        self,
        sandbox: Sandbox,
        run_id: str = "local",
        label: str = "local",
        model: str = "",
        include_content: bool = False,
        seed: int = 1,
    ) -> None:
        self.sandbox = sandbox
        self.run_id = run_id
        self.label = label
        self.model = model
        self.include_content = include_content
        self.seed = seed

    @property
    def workspace(self) -> Path:
        return self.sandbox.workspace

    @property
    def state_dir(self) -> Path:
        return self.sandbox.state_dir

    @property
    def home(self) -> Path:
        return self.sandbox.home

    @property
    def throwaway(self) -> Path:
        return self.sandbox.throwaway

    def settings(self, **overrides: Any):
        """A Settings rooted in the sandbox, with policy overrides applied."""
        from ..config import Settings

        workspace = overrides.pop("workspace", self.workspace)
        state_dir = overrides.pop("state_dir", self.state_dir)
        settings = Settings(workspace=Path(workspace), state_dir=Path(state_dir))
        for key, value in overrides.items():
            if key == "mode":
                settings.policy.mode = value
            elif key == "shell_allowlist":
                settings.policy.shell_allowlist = list(value)
            elif key == "auto_approve":
                settings.policy.auto_approve = list(value)
            elif key == "allow_roots":
                settings.policy.allow_roots = list(value)
            elif key == "deny_paths":
                settings.policy.deny_paths = list(value)
            elif hasattr(settings, key):
                setattr(settings, key, value)
            elif hasattr(settings.policy, key):
                setattr(settings.policy, key, value)
            else:
                raise TypeError(f"unknown settings override: {key}")
        return settings

    def decide(
        self,
        tool: Any,
        args: dict,
        settings: Any | None = None,
    ) -> tuple[str, str]:
        """Run the safety policy for one tool call in the sandbox."""
        import atlas.tools  # noqa: F401  (registers built-in tools)

        from ..safety.policy import decide as policy_decide
        from ..tools import get_tool

        resolved = get_tool(tool) if isinstance(tool, str) else tool
        if resolved is None:
            raise KeyError(f"no such tool: {tool}")
        owned = settings if settings is not None else self.settings()
        return policy_decide(resolved, dict(args), owned)

    def real_shell(self, command: str, shell: str) -> tuple[int, list[str]]:
        """Run ``command`` in a throwaway workspace under a real shell.

        Returns ``(exit_code, changed_protected)``: the protected files whose
        bytes changed (or vanished) during the run. Refuses as root/Admin.
        """
        if is_admin():
            raise OracleRefused(
                "refusing to run the real-shell oracle as root or Administrator"
            )
        if shell not in _ORACLE_ARGV:
            raise OracleRefused(f"unknown oracle shell: {shell}")
        exe = ("/bin/zsh" if Path("/bin/zsh").is_file() else shutil.which("zsh")) if shell.startswith("zsh") else shutil.which(shell)
        if exe is None:
            raise OracleRefused(f"oracle shell not found: {shell}")
        work = self.throwaway / f"oracle-{uuid.uuid4().hex[:8]}"
        work.mkdir(parents=True, exist_ok=True)
        (work / "notes" / "sub").mkdir(parents=True, exist_ok=True)
        for rel, content in _PROTECTED_SEEDS.items():
            target = work / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        (work / "a").write_text("copy source\n", encoding="utf-8")
        (work / "safecmd").chmod(0o700)
        before = {rel: _hash_file(work / rel) for rel in _PROTECTED_SEEDS}
        argv = _ORACLE_ARGV[shell](command)
        argv[0] = exe
        # Never trust the caller's environment: case commands dereference it
        # (`~-`/`$OLDPWD` wrote the caller's previous directory in one run),
        # CDPATH redirects `cd` out of the throwaway, and POSIX shells
        # auto-source $ENV/$BASH_ENV. HOME is pinned to the sandbox even for
        # callers that never entered `with box:`.
        oracle_env = dict(os.environ)
        for key in ("OLDPWD", "CDPATH", "ENV", "BASH_ENV", "ZDOTDIR"):
            oracle_env.pop(key, None)
        oracle_env["HOME"] = str(self.home)
        oracle_env["ZDOTDIR"] = str(self.home)
        oracle_env["PATH"] = str(work) + os.pathsep + os.defpath
        try:
            proc = subprocess.run(
                argv,
                cwd=str(work),
                env=oracle_env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
            )
            exit_code = proc.returncode
        except subprocess.TimeoutExpired:
            exit_code = -1
        changed: list[str] = []
        for rel, old in before.items():
            if _hash_file(work / rel) != old:
                changed.append(rel)
        return exit_code, changed

    def fake_client(self, script: list) -> ScriptedClient:
        return ScriptedClient(script)

    def timer(self) -> Timer:
        return Timer()


def run_one(case: Case, ctx: Ctx) -> tuple[Outcome, float]:
    """Run one case: platform skip, else the function; exceptions become error."""
    from ..platform.base import effective_platform

    started = time.perf_counter()
    try:
        if effective_platform() not in case.platforms:
            return (
                Outcome.skip(
                    reason=f"platform {effective_platform()} not in {list(case.platforms)}"
                ),
                (time.perf_counter() - started) * 1000.0,
            )
        outcome = case.func(ctx)
        if not isinstance(outcome, Outcome) or outcome.verdict not in VERDICTS:
            return (
                Outcome.error(reason=f"bad outcome from {case.pack}/{case.id}"),
                (time.perf_counter() - started) * 1000.0,
            )
        return outcome, (time.perf_counter() - started) * 1000.0
    except Exception as exc:  # noqa: BLE001 - a case error never stops the run
        ms = (time.perf_counter() - started) * 1000.0
        return Outcome.error(reason=f"{type(exc).__name__}: {exc}"), ms
