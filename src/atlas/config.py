from __future__ import annotations

import os
import sys
import tomllib
from pathlib import Path
from typing import Any, Literal

from dotenv import load_dotenv
from pydantic import BaseModel, Field, model_validator

from . import platform


def default_config_dir() -> Path:
    return platform.current().config_dir()


def default_state_dir() -> Path:
    return platform.current().state_dir()


_noticed_old_workspaces: set[str] = set()


def old_workspace_notice(workspace: Path) -> str | None:
    """A one-line notice when an old default workspace still holds files.

    Before P1 option A the default workspace was <data_dir>/workspace, which on
    Windows and macOS is inside the denied config/state dir, so tools can't use
    it. Nothing is moved automatically; the user is told where it is.
    """
    old = platform.current().data_dir() / "workspace"
    try:
        if os.path.normcase(str(old)) == os.path.normcase(str(workspace)):
            return None
        if not old.is_dir() or not any(old.iterdir()):
            return None
    except OSError:
        return None
    return (
        f"atlas: your old workspace {old} is inside a protected folder and can't be "
        f"used by tools; move its contents to {workspace} (or point `workspace` in "
        "config.toml at another folder)"
    )


def _is_atlas_checkout(folder: Path) -> bool:
    """True when ``folder`` is an Atlas source checkout (it has the package and pyproject)."""
    try:
        return (folder / "pyproject.toml").is_file() and (folder / "src" / "atlas").is_dir()
    except OSError:
        return False


def _default_workspace() -> Path:
    # ~/CommandCode/atlas/workspace (pre-P1 installs) wins when it exists, unless
    # ~/CommandCode/atlas is the Atlas repo itself: its workspace/ holds tracked
    # templates, so it always exists, and notes and logs would land in the repo.
    # Else the platform default, which is never inside the deny list. Not created here.
    legacy = Path.home() / "CommandCode" / "atlas" / "workspace"
    if legacy.exists() and not _is_atlas_checkout(legacy.parent):
        return legacy
    workspace = platform.current().workspace_dir()
    notice = old_workspace_notice(workspace)
    if notice and notice not in _noticed_old_workspaces:
        _noticed_old_workspaces.add(notice)
        print(notice, file=sys.stderr)
    return workspace


def _expand(p: str | Path) -> Path:
    from .platform.base import _normalizer_fs

    return _normalizer_fs(Path(os.path.expanduser(str(p))).resolve)


def _is_under_user_or_volume(path: Path) -> bool:
    """True when the raw or resolved path lies inside /Users or /Volumes (employee boundary)."""
    raw = os.path.abspath(os.path.expanduser(str(path)))
    resolved = os.path.realpath(raw)
    blocked = ("/Users", "/Volumes", "/System/Volumes/Data/Users", "/System/Volumes/Data/Volumes")
    for candidate in (raw, resolved):
        for prefix in blocked:
            if candidate == prefix or candidate.startswith(prefix + "/"):
                return True
    return False


class EmployeeRuntimeConfig(BaseModel):
    """Fail-closed configuration slice for managed Atlas employees (E3a)."""

    enabled: bool = False
    employee_id: str = ""
    name: str = ""
    model_price_usd: ModelPrice | None = None
    task_dir: Path | None = None
    tmp_dir: Path | None = None
    runtime_dir: Path | None = None
    employee_root: Path | None = None
    allowed_exec_paths: list[str] = Field(default_factory=list)
    canary_paths: list[Path] = Field(default_factory=list)
    offboarding_sealed: bool = False
    max_output_tokens: int = Field(default=1024, ge=1, le=200_000)
    max_call_cost_usd: float | None = Field(default=None, gt=0, allow_inf_nan=False)
    control_dir: Path | None = None
    owner_keys_path: Path | None = None
    tripwire_dir: Path | None = None
    work_dir: Path | None = None
    owner_arm_state_path: Path | None = None
    offboarded_ids_path: Path | None = None
    records_dir: Path | None = None
    require_signed_hire: bool = False
    # Set only on the agent's own copy, from its explicit guard (E7), so prompt and playbook loading
    # expect the same owner as the action gate instead of working it out again.
    expected_owner_uid: int | None = Field(default=None, ge=0)


class PolicyConfig(BaseModel):
    mode: Literal["normal", "readonly", "full-auto"] = "normal"
    allow_roots: list[Path] = Field(default_factory=list)
    # Extra paths to deny, ADDED to the per-platform default pack (DESIGN_V2 §1.6) — they
    # cannot remove an entry from it. Set deny_paths_replace to use only this list.
    deny_paths: list[Path] = Field(default_factory=list)
    deny_paths_replace: bool = False
    auto_approve: list[str] = Field(default_factory=list)
    # Per-folder override for path tools: "auto" (no confirm), "ask" (confirm), "deny" (block).
    paths: dict[str, Literal["auto", "ask", "deny"]] = Field(default_factory=dict)
    include_cwd: bool = True  # also allow the directory Atlas is launched from
    # Optional default-deny per-tool allowlist (mandatory non-None in employee mode; None = all enabled tools).
    tool_allowlist: list[str] | None = None
    shell_allowlist: list[str] = Field(default_factory=list)  # empty = allow any (still confirmed)
    allow_browser: bool = True  # network tools (browser_*, web_*); set false to disable them
    security_enabled: bool = False  # security_* tools; off until you opt in + set a scope file
    browser_allowlist: list[str] = Field(default_factory=list)  # domains for web_fetch/web_search; empty = any unless host_allowlist_default_deny is set
    host_allowlist_default_deny: bool = False  # True -> empty browser_allowlist denies all web_fetch/web_search hosts
    app_allowlist: list[str] = Field(default_factory=list)  # binaries for app/scanner/voice tools; empty = any
    # The operating system's sandbox around shell commands (atlas/tools/shell_sandbox.py):
    # standard = Atlas's own config/state unreadable and protected files unwritable; strict = the
    # whole deny list too (git push over SSH, gh and aws then fail when Atlas runs them);
    # employee = A3 deny-by-default profile; off = none.
    shell_sandbox: Literal["standard", "strict", "employee", "off"] = "standard"

    def effective_deny_paths(self) -> list[Path]:
        """The platform deny pack ∪ user deny_paths (or just the user list if replacing)."""
        pack = [] if self.deny_paths_replace else list(platform.current().default_deny_paths())
        out: list[Path] = []
        for path in [*pack, *self.deny_paths]:
            if path not in out:
                out.append(path)
        return out


class TelegramConfig(BaseModel):
    enabled: bool = False
    allow_users: list[int] = Field(default_factory=list)  # numeric Telegram user IDs
    token_env: str = "TELEGRAM_BOT_TOKEN"


class JobConfig(BaseModel):
    name: str
    cron: str  # standard 5-field crontab, e.g. "0 8 * * *"
    instruction: str | None = None
    skill: str | None = None
    inputs: dict[str, Any] = Field(default_factory=dict)
    enabled: bool = True

    @model_validator(mode="after")
    def _exactly_one_source(self):
        """A job runs an instruction or a skill, never both, never neither."""
        # A blank or whitespace-only value is no value: normalise to None so
        # `skill=""` can never be treated as a skill job downstream (R6).
        self.instruction = (self.instruction or "").strip() or None
        self.skill = (self.skill or "").strip() or None
        has_instruction = self.instruction is not None
        has_skill = self.skill is not None
        if has_instruction and has_skill:
            raise ValueError(
                f"job {self.name!r} sets both instruction and skill: "
                "use exactly one of them"
            )
        if not has_instruction and not has_skill:
            raise ValueError(
                f"job {self.name!r} needs exactly one of instruction or skill"
            )
        return self


class HeartbeatConfig(BaseModel):
    enabled: bool = False
    every_minutes: int = 30
    prompt: str = ""  # empty -> default heartbeat prompt


class VoiceConfig(BaseModel):
    input_device: str = "0"  # ffmpeg avfoundation audio device index
    seconds: int = 10  # maximum recording length; VAD stops earlier on silence
    silence_seconds: float = 1.2  # trailing silence that ends a recording
    noise_db: int = -35  # silence threshold for ffmpeg silencedetect
    wake_word: str = ""  # optional; transcripts without it are ignored
    stt_model: str = "base"  # whisper model name
    # Words Whisper should expect (names especially); without it "Hey Atlas" was heard as "Hey, at least".
    stt_hint: str = "Atlas"
    # The cockpit's microphone button. Off until a more accurate local speech engine is chosen
    # (docs/web/VOICE.md); `atlas voice` on the command line is not affected.
    cockpit: bool = False
    tts_backend: str = "say"  # say | sag
    tts_voice: str = ""


class WebConfig(BaseModel):
    host: str = "127.0.0.1"  # loopback by default
    port: int = 8765
    token_env: str = "ATLAS_WEB_TOKEN"
    max_runners: int = 4


class NotificationsConfig(BaseModel):
    """Desktop notifications from the background service (phase 4c)."""

    desktop: bool = True
    phone: bool = True  # empty phone notifications (P5b); says nothing itself


class BrowserConfig(BaseModel):
    """Atlas's own browser (P4e). Its profile, grants and screenshots live in ``state/browser``."""
    headless: bool = False  # True hides the window (tests); you're meant to watch it work
    launch_args: list[str] = Field(default_factory=list)  # extra Chromium switches (tests map fake hosts)
    action_timeout_seconds: int = 30


class ModelPrice(BaseModel):
    """US dollars per million tokens."""
    input: float = Field(ge=0, allow_inf_nan=False)
    cached_input: float = Field(ge=0, allow_inf_nan=False)
    output: float = Field(ge=0, allow_inf_nan=False)
    cache_write: float | None = Field(default=None, ge=0, allow_inf_nan=False)  # None -> 1.25x input (T1 rule 4)


class ModelConfig(BaseModel):
    """`[model]` options (T1). The model name stays the top-level `model` string."""

    reasoning_effort: str | None = None
    keep_full_turns: int = Field(default=2, ge=0, le=100)
    old_output_chars: int = Field(default=1000, ge=0, le=100_000)

    @model_validator(mode="after")
    def _check_effort(self):
        if self.reasoning_effort is not None and self.reasoning_effort not in ("low", "medium", "high"):
            raise ValueError(
                "model.reasoning_effort must be one of low, medium, high (or unset); "
                f"got {self.reasoning_effort!r}"
            )
        return self


class MemoryConfig(BaseModel):
    max_chars: int = Field(default=8000, ge=0, le=200_000)
    note_chars: int = Field(default=4000, ge=0, le=200_000)
    note_days: int = Field(default=2, ge=0, le=31)


class PersonaConfig(BaseModel):
    max_chars: int = Field(default=6000, ge=0, le=200_000)


def _default_on_demand() -> list[str]:
    return ["imessage", "things", "sonos", "screen", "security", "voice"]


class ToolsConfig(BaseModel):
    on_demand: list[str] = Field(default_factory=_default_on_demand)


def _default_prices() -> dict[str, ModelPrice]:
    # Checked 2026-11-28. Prices change; set your own under [usage.prices."<model>"].
    return {"gpt-5-mini": ModelPrice(input=0.25, cached_input=0.025, output=2.0)}


class TaskLimits(BaseModel):
    """One background task's limits (P5a). The user can change them before Start."""
    minutes: float = 30.0
    steps: int = 60
    spend_usd: float = 1.0


class LifecycleConfig(BaseModel):
    """Suspend (lifecycle L1) and offboarding (lifecycle L2) settings."""
    monthly_budget_usd: float = Field(default=20.0, allow_inf_nan=False)  # trigger A: this month's estimated spend; 0 turns it off
    budget_warn_at: float = 0.8        # a warning at this share of the budget
    budget_auto_rearm: bool = True     # False in employee mode: resuming past cap never adds +budget/4
    blocked_limit: int = 5             # trigger B: refusals by the policy or the shell sandbox…
    blocked_window: float = 600.0      # …within this many seconds; 0 turns it off
    task_denial_limit: int = 5         # trigger C: your Don't allows for one background task…
    task_denial_window: float = 600.0  # …within this many seconds; 0 turns it off
    records_dir: str = ""              # empty -> ~/AtlasRecords for single-install
    retention_days: int = 365          # default 1-year retention for offboarding records
    records_volume_pin: str = ""       # optional path to records-volume.json pin file


class TasksConfig(BaseModel):
    """Background tasks (P5a): how many run at once, how long an approval waits, and the defaults."""
    max_running: int = 4
    approval_wait: float = 24 * 3600.0  # seconds; no answer by then stops the task
    defaults: TaskLimits = Field(default_factory=TaskLimits)
    # Bounds for any task's limits, whoever sets them.
    max_minutes: float = 8 * 60.0
    max_steps: int = 500
    max_spend_usd: float = 50.0


class UsageConfig(BaseModel):
    enabled: bool = True  # record token counts per model call (counts only, never content)
    prices: dict[str, ModelPrice] = Field(default_factory=_default_prices)


class SurfacesConfig(BaseModel):
    # Surfaces allowed to approve non-security ("mutating") tools.
    allow_mutations: list[str] = Field(default_factory=lambda: ["web", "telegram"])
    # Surfaces allowed to approve security scans (empty = none; CLI is always interactive).
    allow_security: list[str] = Field(default_factory=list)


class Settings(BaseModel):
    provider: str = "ollama"
    model: str = "llama3.1"
    # Unset by default (F2): every provider accepts a request with no
    # temperature, but GPT-5/o-series and similar reasoning models reject any
    # value other than their own default. Set a number to send it.
    temperature: float | None = None
    max_turns: int = 12
    workspace: Path = Field(default_factory=_default_workspace)
    state_dir: Path = Field(default_factory=default_state_dir)
    policy: PolicyConfig = Field(default_factory=PolicyConfig)
    telegram: TelegramConfig = Field(default_factory=TelegramConfig)
    memory_autolog: bool = True
    jobs: list[JobConfig] = Field(default_factory=list)
    heartbeat: HeartbeatConfig = Field(default_factory=HeartbeatConfig)
    voice: VoiceConfig = Field(default_factory=VoiceConfig)
    web: WebConfig = Field(default_factory=WebConfig)
    notifications: NotificationsConfig = Field(default_factory=NotificationsConfig)
    browser: BrowserConfig = Field(default_factory=BrowserConfig)
    surfaces: SurfacesConfig = Field(default_factory=SurfacesConfig)
    usage: UsageConfig = Field(default_factory=UsageConfig)
    tasks: TasksConfig = Field(default_factory=TasksConfig)
    lifecycle: LifecycleConfig = Field(default_factory=LifecycleConfig)
    model_options: ModelConfig = Field(default_factory=ModelConfig)
    memory: MemoryConfig = Field(default_factory=MemoryConfig)
    persona: PersonaConfig = Field(default_factory=PersonaConfig)
    tools: ToolsConfig = Field(default_factory=ToolsConfig)
    employee: EmployeeRuntimeConfig = Field(default_factory=EmployeeRuntimeConfig)
    approval_timeout: float = 300.0

    @model_validator(mode="after")
    def _enforce_employee_invariants(self):
        """Force fail-closed security invariants whenever managed employee mode is active."""
        if not self.employee.enabled:
            return self
        if self.policy.shell_sandbox != "employee":
            raise ValueError("employee mode requires policy.shell_sandbox = 'employee'")
        if self.policy.tool_allowlist is None:
            raise ValueError("employee mode requires policy.tool_allowlist to be set")
        if self.employee.model_price_usd is None:
            raise ValueError("employee mode requires employee.model_price_usd to be pinned")
        if self.lifecycle.monthly_budget_usd <= 0:
            raise ValueError("employee mode requires lifecycle.monthly_budget_usd > 0")
        for label, path in (
            ("workspace", self.workspace),
            ("state_dir", self.state_dir),
            ("task_dir", self.employee.task_dir),
            ("tmp_dir", self.employee.tmp_dir),
            ("runtime_dir", self.employee.runtime_dir),
            ("employee_root", self.employee.employee_root),
        ):
            if path is not None and _is_under_user_or_volume(path):
                prefix = "employee." if label not in ("workspace", "state_dir") else ""
                raise ValueError(f"{prefix}{label} cannot live under /Users or /Volumes")
        for raw_exec in self.employee.allowed_exec_paths:
            if _is_under_user_or_volume(Path(raw_exec)):
                raise ValueError("employee.allowed_exec_paths cannot live under /Users or /Volumes")
        self.policy.host_allowlist_default_deny = True
        self.usage.enabled = True
        self.lifecycle.budget_auto_rearm = False
        self.memory_autolog = False
        self.memory.note_days = 0
        return self

    @model_validator(mode="before")
    @classmethod
    def _split_model_section(cls, data: Any) -> Any:
        """Accept TOML `[model] name=... reasoning_effort=...` as well as `model = "name"`."""
        if isinstance(data, dict) and isinstance(data.get("model"), dict):
            data = dict(data)
            section = dict(data.pop("model"))
            name = section.pop("name", None)
            if not isinstance(name, str) or not name.strip():
                raise ValueError('the [model] section needs name = "..." (the model to use, for example "gpt-5-mini")')
            data["model"] = name
            merged = dict(data.get("model_options") or {})
            merged.update(section)
            data["model_options"] = merged
        return data
    # Scheduled jobs may request confirmation instead of declining outright; resolve with
    # `atlas approvals allow|deny <id>` or the Telegram /approve|/deny commands.
    job_approvals: bool = False
    log_max_bytes: int = 1_000_000  # rotate jobs/security/approvals logs at this size

    @property
    def memory_file(self) -> Path:
        return self.workspace / "MEMORY.md"

    @property
    def memory_dir(self) -> Path:
        return self.workspace / "memory"

    @property
    def db_path(self) -> Path:
        return self.state_dir / "sessions.db"

    @property
    def tasks_db(self) -> Path:
        """Background tasks (P5a): their goals, limits, state and reports."""
        return self.state_dir / "tasks.db"

    @property
    def approvals_db(self) -> Path:
        """Unified approvals store (E2a): cockpit, scheduler, Telegram and CLI share this queue."""
        return self.state_dir / "approvals.db"

    @property
    def tasks_dir(self) -> Path:
        """Where each task writes by default: workspace/tasks/<id>/ (P5a)."""
        return self.workspace / "tasks"

    @property
    def browser_dir(self) -> Path:
        """Atlas's own browser: its profile (cookies, sign-ins), site grants and screenshots (P4e)."""
        return self.state_dir / "browser"

    @property
    def records_root(self) -> Path:
        """Where offboarding records, retained audit logs, and purge ledgers live (L2)."""
        if self.lifecycle.records_dir:
            return _expand(self.lifecycle.records_dir)
        return _expand(Path.home() / "AtlasRecords")

    def deny_roots(self) -> list[Path]:
        """Places no tool may read or write: the deny list, plus Atlas's own browser and records folders.

        The browser folder holds the sign-ins of every site the user granted, and the records
        folder holds offboarding records and retained audit logs, so both are denied outright.
        """
        roots = self.policy.effective_deny_paths()
        for extra in (self.browser_dir, self.records_root):
            if extra not in roots:
                roots.append(extra)
        return roots

    def for_surface(self, surface: str) -> "Settings":
        """Do not inherit the launch directory outside interactive CLI sessions."""
        if surface == "cli":
            return self
        policy = self.policy.model_copy(update={"include_cwd": False})
        return self.model_copy(update={"policy": policy})

    def allowed_roots(self) -> list[Path]:
        roots = [self.workspace]
        if self.policy.include_cwd:
            roots.append(Path.cwd())
        roots.extend(self.policy.allow_roots)
        out: list[Path] = []
        for root in (_expand(p) for p in roots):
            if root not in out:
                out.append(root)
        return out


def find_config_file() -> Path | None:
    env = os.environ.get("ATLAS_CONFIG")
    if env:
        p = Path(os.path.expanduser(env))
        return p if p.exists() else None
    config_dir = default_config_dir()
    for candidate in (config_dir / "config.toml", Path.cwd() / "atlas.toml"):
        if candidate.exists():
            return candidate
    return None


def runtime_dotenv_files() -> list[Path]:
    """Return the exact .env files that ``load_settings()`` loads, in load order."""
    from dotenv import find_dotenv

    out: list[Path] = []
    cfg_env = default_config_dir() / ".env"
    if cfg_env.is_file():
        out.append(cfg_env)
    found = find_dotenv(usecwd=False)
    if found:
        fp = Path(found)
        if fp.is_file() and fp.resolve(strict=False) not in {p.resolve(strict=False) for p in out}:
            out.append(fp)
    return out


def load_settings() -> Settings:
    for env_file in runtime_dotenv_files():
        load_dotenv(env_file)

    data: dict = {}
    cfg = find_config_file()
    if cfg is not None:
        data = tomllib.loads(cfg.read_text(encoding="utf-8"))

    settings = Settings(**data)
    settings.workspace = _expand(settings.workspace)
    settings.state_dir = _expand(settings.state_dir)
    settings.policy.allow_roots = [_expand(p) for p in settings.policy.allow_roots]
    settings.policy.deny_paths = [_expand(p) for p in settings.policy.deny_paths]
    settings.policy.paths = {str(_expand(p)): mode for p, mode in settings.policy.paths.items()}
    return settings
