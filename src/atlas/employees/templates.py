"""Role templates, default-deny employee config.toml compiler, and narrow-only update enforcement."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import posixpath
import re
import time
import tomllib
from dataclasses import dataclass, replace
from decimal import Decimal
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Iterable, Literal, Sequence

from ..config import Settings, _is_under_user_or_volume
from ..safety.scope import in_scope
from ..tasks.store import check_limits
from .daemon import _VALID_SLUG_RE
from .hire import (
    HireValidationError,
    ModelPriceSpec,
    TemplateChangeSpec,
    _read_bytes_nofollow,
    _to_strict_decimal,
    _validate_nonempty_clean_str,
    decimal_to_str,
    sign_template_change,
    validate_tool_allowlist,
)
from .sandbox import EMPLOYEE_DEFAULT_PATH
from .signing import (
    GENESIS_PREV_HASH,
    DecisionSigner,
    DecisionVerifier,
    SigningError,
    _atomic_write_text,
    canonical_json_bytes,
    validate_safe_identifier,
)

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_PROG_RE = re.compile(r"^[A-Za-z0-9._/+:-]{1,128}$")
_HOST_RE = re.compile(r"^[A-Za-z0-9.*:/_-]{1,253}$")
_POLICY_MODE_ORDER: dict[str, int] = {"readonly": 0, "normal": 1, "full-auto": 2}
_PATH_RULE_ORDER: dict[str, int] = {"deny": 0, "ask": 1, "auto": 2}
_VIRTUAL_WORK_ANCHOR = "/Library/Atlas/employees/_template/work"


class TemplateCompilationError(HireValidationError):
    """Raised when a role template or compiled config.toml violates security constraints."""

    def __init__(self, detail: str, *, code: str = "invalid_template") -> None:
        super().__init__(detail, code=code)


class TemplateWideningError(HireValidationError):
    """Raised when a role-template update widens access without signed authorization."""

    def __init__(self, detail: str, *, code: str = "template_widening_forbidden") -> None:
        super().__init__(detail, code=code)


@dataclass(frozen=True)
class TemplateJobSpec:
    """Scheduled job declaration inside a role template."""

    name: str
    cron: str
    instruction: str | None = None
    skill: str | None = None
    enabled: bool = True

    def __post_init__(self) -> None:
        try:
            validate_safe_identifier(self.name, "job.name")
        except SigningError as exc:
            raise TemplateCompilationError(str(exc), code=exc.code) from exc
        object.__setattr__(self, "cron", _validate_nonempty_clean_str(self.cron, "job.cron", allow_spaces=True))
        fields = self.cron.split()
        if len(fields) != 5:
            raise TemplateCompilationError(f"job.cron must have 5 fields (got {self.cron!r})")
        if not self.instruction and not self.skill:
            raise TemplateCompilationError(f"job {self.name!r} must define instruction or skill")
        if self.instruction is not None:
            object.__setattr__(
                self,
                "instruction",
                _validate_nonempty_clean_str(self.instruction, "job.instruction", allow_spaces=True),
            )
        if self.skill is not None:
            object.__setattr__(self, "skill", _validate_nonempty_clean_str(self.skill, "job.skill"))
        if type(self.enabled) is not bool:
            raise TemplateCompilationError("job.enabled must be a boolean")

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "cron": self.cron,
            "instruction": self.instruction,
            "skill": self.skill,
            "enabled": self.enabled,
        }


def _validate_shell_programs(programs: Iterable[Any]) -> tuple[str, ...]:
    if isinstance(programs, (str, bytes)):
        raise TemplateCompilationError("shell_allowlist must be a sequence of program names")
    out: list[str] = []
    seen: set[str] = set()
    for raw in programs:
        if not isinstance(raw, str) or not _PROG_RE.fullmatch(raw) or "*" in raw:
            raise TemplateCompilationError(f"Invalid shell_allowlist program: {raw!r}")
        if raw not in seen:
            seen.add(raw)
            out.append(raw)
    return tuple(out)


def _validate_hosts(hosts: Iterable[Any]) -> tuple[str, ...]:
    if isinstance(hosts, (str, bytes)):
        raise TemplateCompilationError("allowed_hosts must be a sequence of hosts or CIDRs")
    out: list[str] = []
    seen: set[str] = set()
    for raw in hosts:
        if not isinstance(raw, str):
            raise TemplateCompilationError(f"allowed_hosts entry must be a string (got {raw!r})")
        h = raw.strip().lower()
        if not h or h == "*" or h == "*.*" or not _HOST_RE.fullmatch(h):
            raise TemplateCompilationError(f"Invalid or wildcard allowed_hosts entry: {raw!r}")
        if "/" in h:
            try:
                ipaddress.ip_network(h, strict=False)
            except ValueError as exc:
                raise TemplateCompilationError(f"Invalid CIDR in allowed_hosts: {raw!r}") from exc
        elif "*" in h and not h.startswith("*."):
            raise TemplateCompilationError(f"Only leading '*.domain' wildcards permitted: {raw!r}")
        if h not in seen:
            seen.add(h)
            out.append(h)
    return tuple(out)


def _validate_folder_entries(
    entries: Iterable[Any],
    field_name: str,
    *,
    require_absolute: bool = False,
) -> tuple[str, ...]:
    if isinstance(entries, (str, bytes)):
        raise TemplateCompilationError(f"{field_name} must be a sequence of folder paths")
    out: list[str] = []
    seen: set[str] = set()
    for raw in entries:
        cleaned = _validate_nonempty_clean_str(raw, field_name)
        if cleaned.startswith("~"):
            raise TemplateCompilationError(f"{field_name} cannot use '~' user home expansion: {raw!r}")
        parts = PurePosixPath(cleaned).parts
        if ".." in parts:
            raise TemplateCompilationError(f"{field_name} cannot contain '..': {raw!r}")
        norm = posixpath.normpath(cleaned)
        is_abs = PurePosixPath(norm).is_absolute()
        if require_absolute and not is_abs:
            raise TemplateCompilationError(f"{field_name} entries must be absolute paths: {raw!r}")
        if is_abs and _is_under_user_or_volume(Path(norm)):
            raise TemplateCompilationError(f"{field_name} cannot live under /Users or /Volumes: {raw!r}")
        if norm not in seen:
            seen.add(norm)
            out.append(norm)
    return tuple(out)


@dataclass(frozen=True)
class RoleTemplate:
    """Declarative least-privilege template compiling into default-deny employee config.toml."""

    template_id: str
    template_version: str
    role: str
    description: str
    provider: str
    model: str
    model_price_usd: ModelPriceSpec
    monthly_budget_usd: Decimal
    tool_allowlist: tuple[str, ...]
    shell_allowlist: tuple[str, ...]
    allowed_folders: tuple[str, ...]
    denied_folders: tuple[str, ...] = ()
    path_rules: tuple[tuple[str, Literal["auto", "ask", "deny"]], ...] = ()
    allowed_hosts: tuple[str, ...] = ()
    policy_mode: Literal["readonly", "normal", "full-auto"] = "normal"
    allow_browser: bool = False
    security_enabled: bool = False
    auto_approve: tuple[str, ...] = ()
    allowed_exec_paths: tuple[str, ...] = tuple(EMPLOYEE_DEFAULT_PATH.split(":"))
    jobs: tuple[TemplateJobSpec, ...] = ()
    shell_sandbox: Literal["employee"] = "employee"
    max_output_tokens: int = 8192
    max_call_cost_usd: Decimal | None = Decimal("0.50")
    task_max_minutes: Decimal = Decimal("30")
    task_max_steps: int = 40
    task_max_spend_usd: Decimal = Decimal("5.00")

    def __post_init__(self) -> None:
        object.__setattr__(self, "template_id", _validate_nonempty_clean_str(self.template_id, "template_id"))
        object.__setattr__(
            self,
            "template_version",
            _validate_nonempty_clean_str(self.template_version, "template_version"),
        )
        object.__setattr__(self, "role", _validate_nonempty_clean_str(self.role, "role"))
        object.__setattr__(
            self,
            "description",
            _validate_nonempty_clean_str(self.description, "description", allow_spaces=True),
        )
        object.__setattr__(self, "provider", _validate_nonempty_clean_str(self.provider, "provider"))
        object.__setattr__(self, "model", _validate_nonempty_clean_str(self.model, "model"))
        if not isinstance(self.model_price_usd, ModelPriceSpec):
            raise TemplateCompilationError("model_price_usd must be a ModelPriceSpec")
        object.__setattr__(
            self,
            "monthly_budget_usd",
            _to_strict_decimal(self.monthly_budget_usd, "monthly_budget_usd", positive=True),
        )
        object.__setattr__(self, "tool_allowlist", validate_tool_allowlist(self.tool_allowlist))
        object.__setattr__(self, "shell_allowlist", _validate_shell_programs(self.shell_allowlist))
        object.__setattr__(self, "allowed_folders", _validate_folder_entries(self.allowed_folders, "allowed_folders"))
        object.__setattr__(self, "denied_folders", _validate_folder_entries(self.denied_folders, "denied_folders"))

        clean_rules: list[tuple[str, Literal["auto", "ask", "deny"]]] = []
        seen_rule_paths: set[str] = set()
        for p, mode in self.path_rules:
            norm_p = _validate_folder_entries([p], "path_rules")[0]
            if mode not in _PATH_RULE_ORDER:
                raise TemplateCompilationError(f"Invalid path_rules mode: {mode!r}")
            if norm_p in seen_rule_paths:
                raise TemplateCompilationError(f"Duplicate path_rules entry for {norm_p!r}")
            seen_rule_paths.add(norm_p)
            clean_rules.append((norm_p, mode))
        object.__setattr__(self, "path_rules", tuple(clean_rules))

        object.__setattr__(self, "allowed_hosts", _validate_hosts(self.allowed_hosts))
        if self.policy_mode not in _POLICY_MODE_ORDER:
            raise TemplateCompilationError(f"Invalid policy_mode: {self.policy_mode!r}")
        if type(self.allow_browser) is not bool:
            raise TemplateCompilationError("allow_browser must be bool")
        if type(self.security_enabled) is not bool:
            raise TemplateCompilationError("security_enabled must be bool")
        object.__setattr__(self, "auto_approve", validate_tool_allowlist(self.auto_approve))
        object.__setattr__(
            self,
            "allowed_exec_paths",
            _validate_folder_entries(self.allowed_exec_paths, "allowed_exec_paths", require_absolute=True),
        )
        jobs_tuple = tuple(self.jobs)
        seen_jobs: set[str] = set()
        for job in jobs_tuple:
            if not isinstance(job, TemplateJobSpec):
                raise TemplateCompilationError("jobs entries must be TemplateJobSpec instances")
            if job.name in seen_jobs:
                raise TemplateCompilationError(f"Duplicate job name: {job.name!r}")
            seen_jobs.add(job.name)
        object.__setattr__(self, "jobs", jobs_tuple)

        if self.shell_sandbox != "employee":
            raise TemplateCompilationError("Employee templates must force shell_sandbox='employee'")
        if type(self.max_output_tokens) is not int or self.max_output_tokens <= 0:
            raise TemplateCompilationError("max_output_tokens must be positive integer")
        if self.max_call_cost_usd is not None:
            object.__setattr__(
                self,
                "max_call_cost_usd",
                _to_strict_decimal(self.max_call_cost_usd, "max_call_cost_usd", positive=True),
            )
        object.__setattr__(
            self,
            "task_max_minutes",
            _to_strict_decimal(self.task_max_minutes, "task_max_minutes", positive=True),
        )
        if self.task_max_minutes < Decimal("1"):
            raise TemplateCompilationError("task_max_minutes must be at least 1 minute")
        if type(self.task_max_steps) is not int or self.task_max_steps <= 0:
            raise TemplateCompilationError("task_max_steps must be positive integer")
        object.__setattr__(
            self,
            "task_max_spend_usd",
            _to_strict_decimal(self.task_max_spend_usd, "task_max_spend_usd", positive=True),
        )

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "template_id": self.template_id,
            "template_version": self.template_version,
            "role": self.role,
            "description": self.description,
            "provider": self.provider,
            "model": self.model,
            "model_price_usd": self.model_price_usd.to_payload_dict(),
            "monthly_budget_usd": decimal_to_str(self.monthly_budget_usd),
            "tool_allowlist": list(self.tool_allowlist),
            "shell_allowlist": list(self.shell_allowlist),
            "allowed_folders": list(self.allowed_folders),
            "denied_folders": list(self.denied_folders),
            "path_rules": [[p, m] for p, m in self.path_rules],
            "allowed_hosts": list(self.allowed_hosts),
            "policy_mode": self.policy_mode,
            "allow_browser": self.allow_browser,
            "security_enabled": self.security_enabled,
            "auto_approve": list(self.auto_approve),
            "allowed_exec_paths": list(self.allowed_exec_paths),
            "jobs": [j.to_canonical_dict() for j in self.jobs],
            "shell_sandbox": self.shell_sandbox,
            "max_output_tokens": self.max_output_tokens,
            "max_call_cost_usd": (
                decimal_to_str(self.max_call_cost_usd) if self.max_call_cost_usd is not None else None
            ),
            "task_max_minutes": decimal_to_str(self.task_max_minutes),
            "task_max_steps": self.task_max_steps,
            "task_max_spend_usd": decimal_to_str(self.task_max_spend_usd),
        }


JUNO_PILOT_TEMPLATE = RoleTemplate(
    template_id="juno_pilot",
    template_version="2026.12.06",
    role="junior_developer",
    description="Juno pilot coding employee scoped to named repos, offline A3 sandbox, and typed approvals",
    provider="openai",
    model="gpt-5-mini",
    model_price_usd=ModelPriceSpec(
        input=Decimal("0.25"),
        cached_input=Decimal("0.025"),
        output=Decimal("2.00"),
        cache_write=Decimal("0.3125"),
    ),
    monthly_budget_usd=Decimal("25.00"),
    tool_allowlist=(
        "fs_list",
        "fs_read",
        "fs_search",
        "fs_write",
        "fs_mkdir",
        "fs_move",
        "fs_delete",
        "shell_run",
        "skill_use",
        "gh_read_issue",
        "gh_comment_issue",
        "gh_clone_repo",
        "gh_push_branch",
        "gh_open_draft_pr",
        "gh_request_review",
        "gh_read_pr_comments",
        "gh_reply_pr_comment",
    ),
    shell_allowlist=(
        "git",
        "python3",
        "pytest",
        "ruff",
        "ls",
        "cat",
        "head",
        "tail",
        "wc",
        "grep",
        "find",
        "sort",
        "uniq",
        "diff",
        "mkdir",
    ),
    allowed_folders=("repos", "tasks"),
    denied_folders=(),
    path_rules=(("tasks", "auto"), ("repos", "ask")),
    allowed_hosts=(),
    policy_mode="normal",
    allow_browser=False,
    security_enabled=False,
    auto_approve=(),
    allowed_exec_paths=tuple(EMPLOYEE_DEFAULT_PATH.split(":")),
    jobs=(),
    shell_sandbox="employee",
    max_output_tokens=8192,
    max_call_cost_usd=Decimal("0.50"),
    task_max_minutes=Decimal("30"),
    task_max_steps=40,
    task_max_spend_usd=Decimal("5.00"),
)


@dataclass(frozen=True)
class CompiledEmployeeConfig:
    """Compiled employee runtime configuration paired with validated Settings and pinned SHA-256."""

    employee: str
    employee_id: str
    template_id: str
    template_version: str
    template_sha256: str
    config_sha256: str
    toml_text: str
    settings: Settings
    config_path: Path | None
    folders: tuple[str, ...]
    programs: tuple[str, ...]
    hosts: tuple[str, ...]
    jobs: tuple[str, ...]
    sandbox_mode: str = "employee"


def template_sha256(template: RoleTemplate) -> str:
    """Deterministic SHA-256 digest of a RoleTemplate's canonical JSON representation."""
    return hashlib.sha256(canonical_json_bytes(template.to_canonical_dict())).hexdigest()


def role_template_from_dict(data: dict[str, Any]) -> RoleTemplate:
    """Build and validate a `RoleTemplate` from a TOML/JSON mapping."""
    if not isinstance(data, dict):
        raise TemplateCompilationError("Role template must be a mapping")
    for req_key in (
        "template_id",
        "template_version",
        "role",
        "description",
        "provider",
        "model",
        "model_price_usd",
        "monthly_budget_usd",
    ):
        if req_key not in data or data[req_key] is None:
            raise TemplateCompilationError(f"Role template missing required field {req_key!r}")
    try:
        prices = ModelPriceSpec.from_payload(data["model_price_usd"])
    except HireValidationError as exc:
        raise TemplateCompilationError(str(exc), code=exc.code) from exc

    jobs_raw = data.get("jobs") or []
    if not isinstance(jobs_raw, list):
        raise TemplateCompilationError("jobs must be a list of job tables")
    try:
        jobs = tuple(
            TemplateJobSpec(
                name=j["name"],
                cron=j["cron"],
                instruction=j.get("instruction"),
                skill=j.get("skill"),
                enabled=j.get("enabled", True),
            )
            for j in jobs_raw
        )
    except (KeyError, TypeError) as exc:
        raise TemplateCompilationError(f"Invalid job entry in role template: {exc}") from exc

    rules_raw = data.get("path_rules") or {}
    if isinstance(rules_raw, dict):
        path_rules = tuple((k, v) for k, v in rules_raw.items())
    else:
        try:
            path_rules = tuple((item[0], item[1]) for item in rules_raw)
        except (TypeError, IndexError) as exc:
            raise TemplateCompilationError(f"Invalid path_rules entry: {exc}") from exc

    allow_browser = data.get("allow_browser", False)
    if type(allow_browser) is not bool:
        raise TemplateCompilationError("allow_browser must be bool")
    security_enabled = data.get("security_enabled", False)
    if type(security_enabled) is not bool:
        raise TemplateCompilationError("security_enabled must be bool")
    max_output_tokens = data.get("max_output_tokens", 8192)
    if type(max_output_tokens) is not int:
        raise TemplateCompilationError("max_output_tokens must be int")
    task_max_steps = data.get("task_max_steps", 40)
    if type(task_max_steps) is not int:
        raise TemplateCompilationError("task_max_steps must be int")

    if "allowed_exec_paths" not in data or data.get("allowed_exec_paths") is None:
        exec_paths = tuple(EMPLOYEE_DEFAULT_PATH.split(":"))
    else:
        raw_exec = data["allowed_exec_paths"]
        if isinstance(raw_exec, (str, bytes)) or not isinstance(raw_exec, (list, tuple)):
            raise TemplateCompilationError("allowed_exec_paths must be a sequence of absolute paths")
        exec_paths = tuple(raw_exec)

    raw_max_call = data.get("max_call_cost_usd", "0.50")
    return RoleTemplate(
        template_id=data["template_id"],
        template_version=str(data["template_version"]),
        role=data["role"],
        description=data["description"],
        provider=data["provider"],
        model=data["model"],
        model_price_usd=prices,
        monthly_budget_usd=data["monthly_budget_usd"],
        tool_allowlist=tuple(data.get("tool_allowlist") or ()),
        shell_allowlist=tuple(data.get("shell_allowlist") or ()),
        allowed_folders=tuple(data.get("allowed_folders") or ()),
        denied_folders=tuple(data.get("denied_folders") or ()),
        path_rules=path_rules,
        allowed_hosts=tuple(data.get("allowed_hosts") or ()),
        policy_mode=data.get("policy_mode", "normal"),
        allow_browser=allow_browser,
        security_enabled=security_enabled,
        auto_approve=tuple(data.get("auto_approve") or ()),
        allowed_exec_paths=exec_paths,
        jobs=jobs,
        shell_sandbox=data.get("shell_sandbox", "employee"),
        max_output_tokens=max_output_tokens,
        max_call_cost_usd=(None if raw_max_call is None else raw_max_call),
        task_max_minutes=data.get("task_max_minutes", "30"),
        task_max_steps=task_max_steps,
        task_max_spend_usd=data.get("task_max_spend_usd", "5.00"),
    )


def role_template_from_toml(path: Path) -> RoleTemplate:
    """Load and strictly validate a `RoleTemplate` from a UTF-8 TOML file."""
    text = path.read_text(encoding="utf-8")
    try:
        parsed = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise TemplateCompilationError(f"Invalid role template TOML in {path}: {exc}") from exc
    return role_template_from_dict(parsed)


def _resolve_folder(folder: str, work_dir: Path) -> Path:
    if work_dir.is_symlink():
        raise TemplateCompilationError(
            f"Employee work_dir cannot be a symlink: {work_dir}",
            code="symlink_not_allowed",
        )
    work_resolved = work_dir.resolve(strict=False)

    def _reject_symlink_components(anchor: Path, rel_parts: tuple[str, ...]) -> None:
        cur = anchor
        for part in rel_parts:
            if part in ("", "."):
                continue
            cur = cur / part
            if cur.is_symlink():
                raise TemplateCompilationError(
                    f"Employee folder cannot traverse symlink component: {cur}",
                    code="symlink_not_allowed",
                )

    p = PurePosixPath(folder)
    if p.is_absolute():
        norm = Path(posixpath.normpath(folder))
        if norm.is_symlink():
            raise TemplateCompilationError(
                f"Employee folder cannot be a symlink: {norm}",
                code="symlink_not_allowed",
            )
        if norm.is_relative_to(work_dir):
            _reject_symlink_components(work_dir, norm.relative_to(work_dir).parts)
        elif norm.is_relative_to(work_resolved):
            _reject_symlink_components(work_resolved, norm.relative_to(work_resolved).parts)
        resolved = norm
        real_target = norm.resolve(strict=False)
        if _is_under_user_or_volume(real_target):
            raise TemplateCompilationError(f"Employee folder resolves under /Users or /Volumes: {real_target}")
    else:
        rel_norm = posixpath.normpath(folder)
        rel_parts = PurePosixPath(rel_norm).parts
        _reject_symlink_components(work_dir, rel_parts)
        _reject_symlink_components(work_resolved, rel_parts)
        joined = (work_resolved / rel_norm).resolve(strict=False)
        lex_target = work_resolved / rel_norm if rel_norm != "." else work_resolved
        if joined != lex_target or not joined.is_relative_to(work_resolved):
            raise TemplateCompilationError(f"Relative folder escapes employee work_dir: {folder!r}")
        resolved = joined
    if _is_under_user_or_volume(resolved):
        raise TemplateCompilationError(f"Employee folder cannot live under /Users or /Volumes: {resolved}")
    return resolved


def _toml_string(val: str) -> str:
    try:
        val.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise TemplateCompilationError("TOML string contains invalid lone Unicode surrogate") from exc
    return json.dumps(val, ensure_ascii=False).replace("\x7f", "\\u007f")


def _toml_key(key: str) -> str:
    if re.fullmatch(r"[A-Za-z0-9_-]+", key):
        return key
    return _toml_string(key)


def _toml_value(val: Any) -> str:
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, (int, float)):
        return str(val)
    if isinstance(val, Decimal):
        return decimal_to_str(val)
    if isinstance(val, str):
        return _toml_string(val)
    if isinstance(val, (list, tuple)):
        return "[" + ", ".join(_toml_value(item) for item in val) + "]"
    raise TemplateCompilationError(f"Unsupported TOML value type: {type(val).__name__}")


def _emit_toml_table(lines: list[str], prefix: str | None, table: dict[str, Any]) -> None:
    scalars: list[tuple[str, Any]] = []
    subtables: list[tuple[str, dict[str, Any]]] = []
    array_tables: list[tuple[str, list[dict[str, Any]]]] = []
    for k, v in table.items():
        if v is None:
            continue
        if isinstance(v, dict):
            subtables.append((k, v))
        elif isinstance(v, list) and v and all(isinstance(item, dict) for item in v):
            array_tables.append((k, v))
        else:
            scalars.append((k, v))

    if prefix is not None:
        lines.append(f"[{prefix}]")
    for k, v in scalars:
        lines.append(f"{_toml_key(k)} = {_toml_value(v)}")
    for k, sub in subtables:
        lines.append("")
        sub_prefix = f"{prefix}.{_toml_key(k)}" if prefix else _toml_key(k)
        _emit_toml_table(lines, sub_prefix, sub)
    for k, items in array_tables:
        arr_prefix = f"{prefix}.{_toml_key(k)}" if prefix else _toml_key(k)
        for item in items:
            lines.append("")
            lines.append(f"[[{arr_prefix}]]")
            _emit_toml_table(lines, None, item)


def _render_toml(document: dict[str, Any]) -> str:
    lines: list[str] = []
    _emit_toml_table(lines, None, document)
    return "\n".join(lines).rstrip() + "\n"


def compile_role_template(
    template: RoleTemplate,
    *,
    employee: str,
    employee_id: str,
    base_dir: Path = Path("/Library/Atlas"),
    output_path: Path | None = None,
    task_dir: Path | None = None,
    canary_paths: Sequence[Path] = (),
) -> CompiledEmployeeConfig:
    """Compile a RoleTemplate into default-deny `control/config.toml` and pin `config_sha256`."""
    if not isinstance(employee, str) or not _VALID_SLUG_RE.fullmatch(employee):
        raise TemplateCompilationError("employee slug must match ^[a-z0-9]{1,16}$")
    if employee == "verify":
        raise TemplateCompilationError("employee slug 'verify' is reserved")
    try:
        validate_safe_identifier(employee_id, "employee_id")
    except SigningError as exc:
        raise TemplateCompilationError(str(exc), code=exc.code) from exc

    if _is_under_user_or_volume(base_dir):
        raise TemplateCompilationError(f"base_dir cannot live under /Users or /Volumes: {base_dir}")

    if "shell_run" in template.tool_allowlist and not template.shell_allowlist:
        raise TemplateCompilationError(
            "shell_allowlist must be non-empty when shell_run is in tool_allowlist"
        )

    emp_root = base_dir / "employees" / employee
    work_dir = emp_root / "work"
    state_dir = emp_root / "control"
    runtime_dir = base_dir / "runtime"
    tmp_dir = emp_root / "tmp"

    for path in (emp_root, work_dir, state_dir, runtime_dir, tmp_dir, task_dir, *canary_paths):
        if path is not None and _is_under_user_or_volume(path):
            raise TemplateCompilationError(f"Employee runtime path cannot live under /Users or /Volumes: {path}")

    allow_roots = [_resolve_folder(f, work_dir) for f in template.allowed_folders]
    if not allow_roots:
        allow_roots = [work_dir]

    mandatory_deny = [
        emp_root / "control",
        emp_root / "home",
        emp_root / "tripwire",
        emp_root / "logs",
        base_dir / "control",
        base_dir / "trust",
    ]
    extra_deny = [_resolve_folder(f, work_dir) for f in template.denied_folders]
    deny_paths = [str(p) for p in (*mandatory_deny, *extra_deny)]

    resolved_path_rules = {
        str(_resolve_folder(p, work_dir)): mode for p, mode in template.path_rules
    }

    jobs_dicts = []
    for job in template.jobs:
        entry: dict[str, Any] = {
            "name": job.name,
            "cron": job.cron,
            "enabled": job.enabled,
        }
        if job.instruction is not None:
            entry["instruction"] = job.instruction
        if job.skill is not None:
            entry["skill"] = job.skill
        jobs_dicts.append(entry)

    prices = template.model_price_usd
    price_table = {
        "input": float(prices.input),
        "cached_input": float(prices.cached_input),
        "output": float(prices.output),
        "cache_write": float(prices.cache_write),
    }

    emp_table: dict[str, Any] = {
        "enabled": True,
        "employee_id": employee_id,
        "name": employee,
        "tmp_dir": str(tmp_dir),
        "runtime_dir": str(runtime_dir),
        "employee_root": str(emp_root),
        "allowed_exec_paths": list(template.allowed_exec_paths),
        "canary_paths": [str(p) for p in canary_paths],
        "offboarding_sealed": False,
        "require_signed_hire": True,
        "max_output_tokens": template.max_output_tokens,
        "model_price_usd": price_table,
    }
    if task_dir is not None:
        emp_table["task_dir"] = str(task_dir)
    if template.max_call_cost_usd is not None:
        emp_table["max_call_cost_usd"] = float(template.max_call_cost_usd)

    doc: dict[str, Any] = {
        "provider": template.provider,
        "model": template.model,
        "workspace": str(allow_roots[0]),
        "state_dir": str(state_dir),
        "memory_autolog": False,
        "job_approvals": True,
        "policy": {
            "mode": template.policy_mode,
            "allow_roots": [str(p) for p in allow_roots],
            "deny_paths": deny_paths,
            "deny_paths_replace": False,
            "auto_approve": list(template.auto_approve),
            "include_cwd": False,
            "tool_allowlist": list(template.tool_allowlist),
            "shell_allowlist": list(template.shell_allowlist),
            "allow_browser": template.allow_browser,
            "security_enabled": template.security_enabled,
            "browser_allowlist": list(template.allowed_hosts),
            "host_allowlist_default_deny": True,
            "app_allowlist": [],
            "shell_sandbox": "employee",
            "paths": resolved_path_rules,
        },
        "lifecycle": {
            "monthly_budget_usd": float(template.monthly_budget_usd),
            "budget_warn_at": 0.8,
            "budget_auto_rearm": False,
        },
        "usage": {
            "enabled": True,
            "prices": {template.model: price_table},
        },
        "memory": {
            "note_days": 0,
        },
        "tasks": {
            "max_minutes": float(template.task_max_minutes),
            "max_steps": template.task_max_steps,
            "max_spend_usd": float(template.task_max_spend_usd),
            "defaults": {
                "minutes": min(30.0, float(template.task_max_minutes)),
                "steps": min(60, template.task_max_steps),
                "spend_usd": min(1.0, float(template.task_max_spend_usd)),
            },
        },
        "employee": emp_table,
    }
    if jobs_dicts:
        doc["jobs"] = jobs_dicts

    toml_text = _render_toml(doc)
    try:
        parsed = tomllib.loads(toml_text)
        settings = Settings(**parsed)
        check_limits(settings, None)
    except Exception as exc:
        raise TemplateCompilationError(f"Compiled config failed Settings validation: {exc}") from exc

    cfg_bytes = toml_text.encode("utf-8")
    cfg_sha = hashlib.sha256(cfg_bytes).hexdigest()

    if output_path is not None:
        _atomic_write_text(output_path, toml_text, mode=0o640)

    return CompiledEmployeeConfig(
        employee=employee,
        employee_id=employee_id,
        template_id=template.template_id,
        template_version=template.template_version,
        template_sha256=template_sha256(template),
        config_sha256=cfg_sha,
        toml_text=toml_text,
        settings=settings,
        config_path=output_path,
        folders=tuple(str(p) for p in allow_roots),
        programs=template.shell_allowlist,
        hosts=template.allowed_hosts,
        jobs=tuple(j.name for j in template.jobs),
        sandbox_mode="employee",
    )


def verify_compiled_config_hash(
    config_path: Path,
    expected_sha256: str,
    *,
    expected_owner_uid: int | None = None,
) -> str:
    """Safely read compiled config.toml without following symlinks and verify pinned SHA-256."""
    if not isinstance(expected_sha256, str) or not _HEX64_RE.fullmatch(expected_sha256):
        raise TemplateCompilationError("expected_sha256 must be 64-char lowercase hex")
    raw = _read_bytes_nofollow(config_path, expected_owner_uid=expected_owner_uid, max_mode=0o640)
    actual = hashlib.sha256(raw).hexdigest()
    if actual != expected_sha256:
        raise TemplateCompilationError(
            f"{config_path} SHA-256 ({actual}) does not match pinned config_sha256 ({expected_sha256})",
            code="config_sha256_mismatch",
        )
    return actual


def _norm_virtual_folder(folder: str) -> Path:
    p = PurePosixPath(folder)
    if p.is_absolute():
        return Path(posixpath.normpath(folder))
    return Path(posixpath.normpath(f"{_VIRTUAL_WORK_ANCHOR}/{folder}"))


def _host_covered(old_hosts: tuple[str, ...], new_host: str) -> bool:
    if new_host in old_hosts:
        return True
    if new_host.startswith("*."):
        suffix = new_host[2:]
        for oh in old_hosts:
            if "/" in oh:
                continue
            osuf = oh[2:] if oh.startswith("*.") else oh
            try:
                ipaddress.ip_address(osuf)
                continue
            except ValueError:
                pass
            if suffix == osuf or suffix.endswith("." + osuf):
                return True
        return False
    if "/" in new_host:
        try:
            new_net = ipaddress.ip_network(new_host, strict=False)
        except ValueError:
            return False
        for oh in old_hosts:
            if "/" in oh:
                try:
                    if new_net.subnet_of(ipaddress.ip_network(oh, strict=False)):
                        return True
                except (ValueError, TypeError):
                    pass
        return False
    return in_scope(new_host, list(old_hosts))


def _check_jobs_narrowing(old_jobs: tuple[TemplateJobSpec, ...], new_jobs: tuple[TemplateJobSpec, ...]) -> None:
    old_by_name = {j.name: j for j in old_jobs}
    for nj in new_jobs:
        if nj.name not in old_by_name:
            raise TemplateWideningError(f"Adding new scheduled job {nj.name!r} widens template")
        oj = old_by_name[nj.name]
        if not oj.enabled and nj.enabled:
            raise TemplateWideningError(f"Enabling disabled job {nj.name!r} widens template")
        if nj.enabled and (
            nj.cron != oj.cron or nj.instruction != oj.instruction or nj.skill != oj.skill
        ):
            raise TemplateWideningError(
                f"Altering enabled job {nj.name!r} cron/instruction/skill requires new signed decision"
            )


def _check_path_rules_narrowing(old: RoleTemplate, new: RoleTemplate) -> None:
    old_rules = {_norm_virtual_folder(p): _PATH_RULE_ORDER[m] for p, m in old.path_rules}
    new_rules = {_norm_virtual_folder(p): _PATH_RULE_ORDER[m] for p, m in new.path_rules}
    new_allowed = [_norm_virtual_folder(f) for f in new.allowed_folders] or [Path(_VIRTUAL_WORK_ANCHOR)]
    new_denies = [_norm_virtual_folder(f) for f in new.denied_folders]

    def _effective_mode(path: Path, rules: dict[Path, int], default_mode: int) -> int:
        best: tuple[int, int] | None = None
        for rp, mode in rules.items():
            if path == rp or path.is_relative_to(rp):
                depth = len(rp.parts)
                if best is None or depth > best[0]:
                    best = (depth, mode)
        return best[1] if best is not None else default_mode

    old_default_for_adding = (
        _PATH_RULE_ORDER["auto"]
        if old.policy_mode == "full-auto"
        else (_PATH_RULE_ORDER["deny"] if old.policy_mode == "readonly" else _PATH_RULE_ORDER["ask"])
    )
    new_default_for_removing = (
        _PATH_RULE_ORDER["auto"]
        if (new.policy_mode == "full-auto" or bool(new.auto_approve))
        else (_PATH_RULE_ORDER["deny"] if new.policy_mode == "readonly" else _PATH_RULE_ORDER["ask"])
    )

    for p, old_mode in old_rules.items():
        if old_mode == _PATH_RULE_ORDER["deny"]:
            # Once explicitly denied, it cannot become readable/writable or explicitly downgraded to ask/auto
            if any(p == af or p.is_relative_to(af) or af.is_relative_to(p) for af in new_allowed):
                in_new_denies = any(p == nd or p.is_relative_to(nd) for nd in new_denies)
                eff_new_for_deny = _effective_mode(p, new_rules, _PATH_RULE_ORDER["ask"])
                if eff_new_for_deny > _PATH_RULE_ORDER["deny"] and not (p not in new_rules and in_new_denies):
                    raise TemplateWideningError(f"Relaxing denied path rule on {p} widens read/write access")
        else:
            eff_new = _effective_mode(p, new_rules, new_default_for_removing)
            if eff_new > old_mode:
                raise TemplateWideningError(f"Relaxing path rule on {p} widens access")

    for p, new_mode in new_rules.items():
        if p in old_rules:
            continue
        eff_old = _effective_mode(p, old_rules, old_default_for_adding)
        if new_mode > eff_old:
            raise TemplateWideningError(f"Adding looser path rule on {p} widens access")


def verify_template_narrowing(old: RoleTemplate, new: RoleTemplate) -> None:
    """Verify `new` is strictly equal to or narrower than `old`; raise TemplateWideningError otherwise."""
    if new.provider != old.provider or new.model != old.model:
        raise TemplateWideningError("Changing template provider/model requires a new signed hire or widening")
    if new.model_price_usd != old.model_price_usd:
        raise TemplateWideningError("Changing pinned model pricing requires a new signed hire")

    old_tools = set(old.tool_allowlist)
    new_tools = set(new.tool_allowlist)
    added_tools = sorted(new_tools - old_tools)
    if added_tools:
        raise TemplateWideningError(f"Adding tools {added_tools} widens access")

    if old.shell_allowlist and not new.shell_allowlist and "shell_run" in new_tools:
        raise TemplateWideningError("Clearing non-empty shell_allowlist while shell_run is enabled widens access")
    added_progs = sorted(set(new.shell_allowlist) - set(old.shell_allowlist))
    if added_progs:
        raise TemplateWideningError(f"Adding shell_allowlist programs {added_progs} widens access")

    if not old.allow_browser and new.allow_browser:
        raise TemplateWideningError("Enabling allow_browser widens access")
    if not old.security_enabled and new.security_enabled:
        raise TemplateWideningError("Enabling security_enabled widens access")

    for host in new.allowed_hosts:
        if not _host_covered(old.allowed_hosts, host):
            raise TemplateWideningError(f"Host {host!r} widens allowed_hosts beyond {old.allowed_hosts}")

    old_folders = [_norm_virtual_folder(f) for f in old.allowed_folders] or [Path(_VIRTUAL_WORK_ANCHOR)]
    new_folders = [_norm_virtual_folder(f) for f in new.allowed_folders] or [Path(_VIRTUAL_WORK_ANCHOR)]
    for nf in new_folders:
        if not any(nf == of or nf.is_relative_to(of) for of in old_folders):
            raise TemplateWideningError(f"Folder {str(nf)!r} widens allowed_folders")

    new_denies = [_norm_virtual_folder(f) for f in new.denied_folders]
    for raw_od in old.denied_folders:
        od = _norm_virtual_folder(raw_od)
        if not any(od == nd or od.is_relative_to(nd) for nd in new_denies):
            raise TemplateWideningError(f"Removing denied_folder {raw_od!r} widens access")

    _check_path_rules_narrowing(old, new)

    if _POLICY_MODE_ORDER[new.policy_mode] > _POLICY_MODE_ORDER[old.policy_mode]:
        raise TemplateWideningError(f"policy_mode {old.policy_mode!r} -> {new.policy_mode!r} widens access")

    added_auto = sorted(set(new.auto_approve) - set(old.auto_approve))
    if added_auto:
        raise TemplateWideningError(f"Adding auto_approve tools {added_auto} widens access")

    added_exec = sorted(set(new.allowed_exec_paths) - set(old.allowed_exec_paths))
    if added_exec:
        raise TemplateWideningError(f"Adding allowed_exec_paths {added_exec} widens access")

    if new.monthly_budget_usd > old.monthly_budget_usd:
        raise TemplateWideningError(
            f"Increasing monthly_budget_usd ({old.monthly_budget_usd} -> {new.monthly_budget_usd}) widens access"
        )
    if new.max_output_tokens > old.max_output_tokens:
        raise TemplateWideningError("Increasing max_output_tokens widens budget/output limit")
    if old.max_call_cost_usd is not None:
        if new.max_call_cost_usd is None or new.max_call_cost_usd > old.max_call_cost_usd:
            raise TemplateWideningError("Relaxing max_call_cost_usd widens access")
    if new.task_max_minutes > old.task_max_minutes:
        raise TemplateWideningError("Increasing task_max_minutes widens access")
    if new.task_max_steps > old.task_max_steps:
        raise TemplateWideningError("Increasing task_max_steps widens access")
    if new.task_max_spend_usd > old.task_max_spend_usd:
        raise TemplateWideningError("Increasing task_max_spend_usd widens access")

    _check_jobs_narrowing(old.jobs, new.jobs)


def _has_signed_widening_authorization(
    *,
    compiled: CompiledEmployeeConfig,
    old_template: RoleTemplate,
    new_template: RoleTemplate,
    employee_decisions_path: Path,
    owner_keys_path: Path,
    task_counter: Callable[[str, int], int] | None = None,
    owner_verified_tasks_completed: int | None = None,
    owner_verified_suspensions_since_hire: int | None = None,
    has_post_widening_suspension_or_failed_eval: bool = False,
    now: int | None = None,
) -> tuple[bool, bool]:
    verifier = DecisionVerifier(owner_keys_path, task_counter=task_counter)
    res, envelopes = verifier.load_and_verify_decisions_file(employee_decisions_path, now=now)
    if not res.ok:
        return False, False
    eff = verifier.evaluate_effective_state(
        envelopes,
        now=now,
        owner_verified_tasks_completed=owner_verified_tasks_completed,
        owner_verified_suspensions_since_hire=owner_verified_suspensions_since_hire,
        has_post_widening_suspension_or_failed_eval=has_post_widening_suspension_or_failed_eval,
    )
    if not eff.ok or eff.latest_hire is None:
        return False, False
    hire_payload = eff.latest_hire.get("payload") or {}
    if eff.employee != compiled.employee or eff.employee_id != compiled.employee_id:
        return False, False
    if hire_payload.get("config_sha256") == compiled.config_sha256:
        return True, True
    ts = int(now) if now is not None else int(time.time())
    if (
        eff.widening_valid_until is not None
        and ts < eff.widening_valid_until
        and not eff.widening_rejected_reason
        and not eff.budget_widening_required
    ):
        if new_template.monthly_budget_usd > eff.monthly_budget_usd:
            return False, False
        budget_neutral = replace(
            new_template,
            monthly_budget_usd=min(old_template.monthly_budget_usd, new_template.monthly_budget_usd),
        )
        try:
            verify_template_narrowing(old_template, budget_neutral)
        except TemplateWideningError:
            return False, False
        return True, False
    return False, False


def apply_template_update(
    *,
    old_template: RoleTemplate,
    new_template: RoleTemplate,
    employee: str,
    employee_id: str,
    base_dir: Path = Path("/Library/Atlas"),
    output_path: Path | None = None,
    decisions_path: Path | None = None,
    signer: DecisionSigner | None = None,
    key_id: str | None = None,
    summary: str = "",
    employee_decisions_path: Path | None = None,
    owner_keys_path: Path | None = None,
    task_counter: Callable[[str, int], int] | None = None,
    owner_verified_tasks_completed: int | None = None,
    owner_verified_suspensions_since_hire: int | None = None,
    has_post_widening_suspension_or_failed_eval: bool = False,
    now: int | None = None,
    task_dir: Path | None = None,
    canary_paths: Sequence[Path] = (),
) -> CompiledEmployeeConfig:
    """Enforce narrow-only update (unless backed by signed hire/widening), compile, and sign."""
    if old_template.template_id != new_template.template_id:
        raise TemplateCompilationError(
            f"template_id mismatch: {old_template.template_id!r} != {new_template.template_id!r}"
        )

    widening_exc: TemplateWideningError | None = None
    try:
        verify_template_narrowing(old_template, new_template)
    except TemplateWideningError as exc:
        widening_exc = exc

    resolved_keys = owner_keys_path
    if resolved_keys is None and signer is not None:
        resolved_keys = getattr(getattr(signer, "_verifier", None), "_keys_path", None)

    if widening_exc is not None:
        if employee_decisions_path is None or resolved_keys is None:
            raise widening_exc

    old_compiled = compile_role_template(
        old_template,
        employee=employee,
        employee_id=employee_id,
        base_dir=base_dir,
        output_path=None,
        task_dir=task_dir,
        canary_paths=canary_paths,
    )
    compiled = compile_role_template(
        new_template,
        employee=employee,
        employee_id=employee_id,
        base_dir=base_dir,
        output_path=None,
        task_dir=task_dir,
        canary_paths=canary_paths,
    )

    if widening_exc is None:
        old_resolved_roots = [Path(f).resolve(strict=False) for f in old_compiled.folders]
        new_resolved_roots = [Path(f).resolve(strict=False) for f in compiled.folders]
        for nr in new_resolved_roots:
            if not any(nr == oroot or nr.is_relative_to(oroot) for oroot in old_resolved_roots):
                widening_exc = TemplateWideningError(
                    f"Resolved folder grant {nr} widens compiled allow_roots"
                )
                break
        if widening_exc is None:
            new_resolved_denies = [Path(p).resolve(strict=False) for p in compiled.settings.policy.deny_paths]
            for raw_od in old_compiled.settings.policy.deny_paths:
                od = Path(raw_od).resolve(strict=False)
                if not any(od == nd or od.is_relative_to(nd) for nd in new_resolved_denies):
                    widening_exc = TemplateWideningError(
                        f"Resolved deny path {od} weakens compiled deny_paths"
                    )
                    break

    hire_pinned_new_config = False
    if employee_decisions_path is not None and resolved_keys is not None:
        authorized, hire_pinned_new_config = _has_signed_widening_authorization(
            compiled=compiled,
            old_template=old_template,
            new_template=new_template,
            employee_decisions_path=employee_decisions_path,
            owner_keys_path=Path(resolved_keys),
            task_counter=task_counter,
            owner_verified_tasks_completed=owner_verified_tasks_completed,
            owner_verified_suspensions_since_hire=owner_verified_suspensions_since_hire,
            has_post_widening_suspension_or_failed_eval=has_post_widening_suspension_or_failed_eval,
            now=now,
        )
        if widening_exc is not None and not authorized:
            raise widening_exc
    elif widening_exc is not None:
        raise widening_exc

    has_change_signer = decisions_path is not None and signer is not None and key_id is not None
    if output_path is not None:
        if output_path.exists() or output_path.is_symlink():
            existing_raw = _read_bytes_nofollow(output_path, max_mode=0o640)
            existing_sha = hashlib.sha256(existing_raw).hexdigest()
            if existing_sha not in (old_compiled.config_sha256, compiled.config_sha256):
                raise TemplateCompilationError(
                    f"Existing {output_path} SHA-256 ({existing_sha}) matches neither old nor new compiled template",
                    code="config_sha256_mismatch",
                )
        if compiled.config_sha256 != old_compiled.config_sha256 and not hire_pinned_new_config and not has_change_signer:
            raise TemplateCompilationError(
                "Writing updated config.toml with changed SHA-256 requires signed template_change or new signed hire",
                code="unsigned_config_update",
            )

    if has_change_signer:
        prev_sha = template_sha256(old_template)
        new_sha = template_sha256(new_template)
        change_spec = TemplateChangeSpec(
            template_id=new_template.template_id,
            template_version=new_template.template_version,
            template_sha256=new_sha,
            previous_sha256=prev_sha or GENESIS_PREV_HASH,
            summary=summary or f"Update {new_template.template_id} to {new_template.template_version}",
            target_employee=employee,
            target_employee_id=employee_id,
            previous_config_sha256=old_compiled.config_sha256,
            config_sha256=compiled.config_sha256,
        )
        eff_emp_decisions = employee_decisions_path
        if (
            eff_emp_decisions is None
            and output_path is not None
            and (output_path.parent / "decisions.jsonl").is_file()
        ):
            eff_emp_decisions = output_path.parent / "decisions.jsonl"
        sign_template_change(
            decisions_path=decisions_path,  # type: ignore[arg-type]
            signer=signer,  # type: ignore[arg-type]
            key_id=key_id,  # type: ignore[arg-type]
            spec=change_spec,
            owner_keys_path=owner_keys_path,
            employee_decisions_path=eff_emp_decisions,
            now=now,
        )

    if output_path is not None:
        _atomic_write_text(output_path, compiled.toml_text, mode=0o640)
        compiled = replace(compiled, config_path=output_path)

    return compiled
