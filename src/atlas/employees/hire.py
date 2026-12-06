"""Signed hire records, template-change decision builders, summaries, and fail-closed loaders."""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

from ..config import ModelPrice
from .daemon import _VALID_SLUG_RE
from .signing import (
    AUTONOMY_LEVELS,
    GENESIS_PREV_HASH,
    HIRE_MAX_SECONDS,
    _O_NOFOLLOW,
    DecisionSigner,
    DecisionVerifier,
    EffectiveDecisionState,
    SigningError,
    _assert_no_floats,
    _atomic_write_text,
    _read_text_nofollow,
    assert_owner_owned_fd,
    read_offboarded_ids,
    validate_envelope_schema,
    validate_safe_identifier,
)

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_RESERVED_EMPLOYEE_SLUGS = frozenset({"verify"})
_TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")
_CONTROL_OR_WS_RE = re.compile(r"[\s\x00-\x1f\x7f]")


class HireValidationError(SigningError):
    """Raised when hire or template-change decision inputs violate safety invariants."""

    def __init__(self, detail: str, *, code: str = "invalid_hire_spec") -> None:
        super().__init__(code, detail)


def _validate_sha256_hex(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not _HEX64_RE.fullmatch(value):
        raise HireValidationError(f"{field_name} must be a 64-char lowercase hex SHA-256 digest")
    return value


def _validate_nonempty_clean_str(value: Any, field_name: str, *, allow_spaces: bool = False) -> str:
    if not isinstance(value, str):
        raise HireValidationError(f"{field_name} must be a non-empty string")
    stripped = value.strip()
    if not stripped:
        raise HireValidationError(f"{field_name} must be non-empty")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise HireValidationError(f"{field_name} contains disallowed control characters")
    if not allow_spaces and stripped != value:
        raise HireValidationError(f"{field_name} cannot have leading or trailing whitespace")
    return stripped


def _to_strict_decimal(value: Any, field_name: str, *, positive: bool = False) -> Decimal:
    if isinstance(value, bool) or isinstance(value, float):
        raise HireValidationError(f"{field_name} must be a Decimal or decimal string, never float/bool")
    if isinstance(value, Decimal):
        dec = value
    elif isinstance(value, (int, str)):
        if isinstance(value, str):
            raw = value.strip()
            if not raw or raw != value:
                raise HireValidationError(f"{field_name} must be a clean decimal string")
        try:
            dec = Decimal(str(value))
        except InvalidOperation as exc:
            raise HireValidationError(f"{field_name} is not a valid decimal: {value!r}") from exc
    else:
        raise HireValidationError(f"{field_name} must be a Decimal or decimal string")
    if not dec.is_finite():
        raise HireValidationError(f"{field_name} must be finite")
    if positive and dec <= 0:
        raise HireValidationError(f"{field_name} (budget) must be strictly positive")
    if not positive and dec < 0:
        raise HireValidationError(f"{field_name} must be non-negative")
    return dec


def decimal_to_str(value: Decimal) -> str:
    """Render a finite Decimal cleanly without scientific notation."""
    if not value.is_finite():
        raise HireValidationError("Decimal value must be finite")
    rendered = str(value)
    if "e" in rendered or "E" in rendered:
        rendered = format(value, "f")
    return rendered


def validate_listed_people(people: Iterable[Any]) -> tuple[int, ...]:
    """Require listed_people entries to be positive numeric tool IDs (no handles, bools, or strings)."""
    if isinstance(people, (str, bytes)):
        raise HireValidationError("listed_people must be an iterable of positive integer IDs")
    out: list[int] = []
    seen: set[int] = set()
    for item in people:
        if type(item) is not int or item <= 0:
            raise HireValidationError(
                f"listed_people must contain only positive numeric tool IDs (got {item!r})"
            )
        if item not in seen:
            seen.add(item)
            out.append(item)
    return tuple(out)


def validate_scoped_targets(targets: Iterable[Any]) -> tuple[str, ...]:
    """Validate explicit scoped targets/repos and reject wildcards, handles, or empty targets."""
    if isinstance(targets, (str, bytes)):
        raise HireValidationError("targets must be a sequence of scoped target strings")
    out: list[str] = []
    seen: set[str] = set()
    for raw in targets:
        if not isinstance(raw, str):
            raise HireValidationError(f"targets entries must be strings (got {raw!r})")
        if _CONTROL_OR_WS_RE.search(raw) or not raw:
            raise HireValidationError(f"targets entry contains whitespace or control chars: {raw!r}")
        if "*" in raw:
            raise HireValidationError(f"targets cannot contain wildcards: {raw!r}")
        if raw.startswith("@") or raw.lower() in ("all", "any"):
            raise HireValidationError(f"targets must be explicit scoped repos/targets, not {raw!r}")
        if ".." in raw.split("/") or "." in raw.split("/"):
            raise HireValidationError(f"targets entry cannot contain '.' or '..': {raw!r}")
        if "://" not in raw and (raw.startswith("/") or raw.endswith("/")):
            raise HireValidationError(f"targets repo entry cannot start or end with '/': {raw!r}")
        if "/" in raw and "://" not in raw:
            parts = raw.split("/")
            if len(parts) != 2 or not all(parts):
                raise HireValidationError(f"targets repo entry must be owner/repo: {raw!r}")
        if raw not in seen:
            seen.add(raw)
            out.append(raw)
    if not out:
        raise HireValidationError("targets must contain at least one explicit scoped target")
    return tuple(out)


def validate_tool_allowlist(tools: Iterable[Any]) -> tuple[str, ...]:
    """Validate explicit default-deny tool allowlist names (rejecting wildcards)."""
    if isinstance(tools, (str, bytes)) or tools is None:
        raise HireValidationError("tool_allowlist must be a sequence of explicit tool names")
    out: list[str] = []
    seen: set[str] = set()
    for raw in tools:
        if not isinstance(raw, str) or not _TOOL_NAME_RE.fullmatch(raw):
            raise HireValidationError(f"tool_allowlist contains invalid tool name: {raw!r}")
        if raw not in seen:
            seen.add(raw)
            out.append(raw)
    return tuple(out)


@dataclass(frozen=True)
class ModelPriceSpec:
    """Exact Decimal per-1M-token rates pinned in signed hire decisions."""

    input: Decimal
    cached_input: Decimal
    output: Decimal
    cache_write: Decimal = Decimal("0")

    def __post_init__(self) -> None:
        object.__setattr__(self, "input", _to_strict_decimal(self.input, "model_price_usd.input"))
        object.__setattr__(
            self,
            "cached_input",
            _to_strict_decimal(self.cached_input, "model_price_usd.cached_input"),
        )
        object.__setattr__(self, "output", _to_strict_decimal(self.output, "model_price_usd.output"))
        object.__setattr__(
            self,
            "cache_write",
            _to_strict_decimal(self.cache_write, "model_price_usd.cache_write"),
        )

    def to_payload_dict(self) -> dict[str, str]:
        return {
            "input": decimal_to_str(self.input),
            "cached_input": decimal_to_str(self.cached_input),
            "output": decimal_to_str(self.output),
            "cache_write": decimal_to_str(self.cache_write),
        }

    def to_model_price(self) -> ModelPrice:
        return ModelPrice(
            input=float(self.input),
            cached_input=float(self.cached_input),
            output=float(self.output),
            cache_write=float(self.cache_write),
        )

    @classmethod
    def from_payload(cls, data: Any) -> ModelPriceSpec:
        if not isinstance(data, dict):
            raise HireValidationError("payload.model_price_usd must be a mapping")
        for key in ("input", "cached_input", "output", "cache_write"):
            if key not in data:
                raise HireValidationError(f"payload.model_price_usd missing required key {key!r}")
        return cls(
            input=data["input"],
            cached_input=data["cached_input"],
            output=data["output"],
            cache_write=data["cache_write"],
        )


@dataclass(frozen=True)
class HireSpec:
    """Validated specification for a signed employee hire record."""

    employee: str
    employee_id: str
    role: str
    client: str
    owner: str
    listed_people: tuple[int, ...]
    targets: tuple[str, ...]
    model: str
    model_price_usd: ModelPriceSpec
    monthly_budget_usd: Decimal
    tool_allowlist: tuple[str, ...]
    config_sha256: str
    role_pack_sha256: str
    issued_at: int
    valid_until: int
    probation_stage: str = "probation"

    def __post_init__(self) -> None:
        if not isinstance(self.employee, str) or not _VALID_SLUG_RE.fullmatch(self.employee):
            raise HireValidationError("employee slug must match ^[a-z0-9]{1,16}$")
        if self.employee in _RESERVED_EMPLOYEE_SLUGS:
            raise HireValidationError(f"employee slug {self.employee!r} is reserved")
        try:
            validate_safe_identifier(self.employee_id, "employee_id")
        except SigningError as exc:
            raise HireValidationError(str(exc), code=exc.code) from exc

        object.__setattr__(self, "role", _validate_nonempty_clean_str(self.role, "role"))
        object.__setattr__(self, "client", _validate_nonempty_clean_str(self.client, "client", allow_spaces=True))
        object.__setattr__(self, "owner", _validate_nonempty_clean_str(self.owner, "owner", allow_spaces=True))
        object.__setattr__(self, "listed_people", validate_listed_people(self.listed_people))
        object.__setattr__(self, "targets", validate_scoped_targets(self.targets))
        object.__setattr__(self, "model", _validate_nonempty_clean_str(self.model, "model"))
        if not isinstance(self.model_price_usd, ModelPriceSpec):
            raise HireValidationError("model_price_usd must be a ModelPriceSpec")
        object.__setattr__(
            self,
            "monthly_budget_usd",
            _to_strict_decimal(self.monthly_budget_usd, "monthly_budget_usd", positive=True),
        )
        object.__setattr__(self, "tool_allowlist", validate_tool_allowlist(self.tool_allowlist))
        object.__setattr__(self, "config_sha256", _validate_sha256_hex(self.config_sha256, "config_sha256"))
        object.__setattr__(self, "role_pack_sha256", _validate_sha256_hex(self.role_pack_sha256, "role_pack_sha256"))

        if type(self.issued_at) is not int or self.issued_at < 0:
            raise HireValidationError("issued_at must be a non-negative integer UTC epoch timestamp")
        if type(self.valid_until) is not int or self.valid_until <= self.issued_at:
            raise HireValidationError("valid_until must be strictly greater than issued_at")
        if self.valid_until > self.issued_at + HIRE_MAX_SECONDS:
            raise HireValidationError("valid_until exceeds maximum hire window (366 days)")

        if self.probation_stage not in AUTONOMY_LEVELS:
            raise HireValidationError(f"probation_stage must be one of {AUTONOMY_LEVELS}")


@dataclass(frozen=True)
class TemplateChangeSpec:
    """Validated specification for a signed shared template_change decision."""

    template_id: str
    template_version: str
    template_sha256: str
    previous_sha256: str
    summary: str
    target_employee: str | None = None
    target_employee_id: str | None = None
    previous_config_sha256: str | None = None
    config_sha256: str | None = None
    target_hire_seq: int | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "template_id", _validate_nonempty_clean_str(self.template_id, "template_id"))
        object.__setattr__(
            self,
            "template_version",
            _validate_nonempty_clean_str(self.template_version, "template_version"),
        )
        object.__setattr__(self, "template_sha256", _validate_sha256_hex(self.template_sha256, "template_sha256"))
        object.__setattr__(self, "previous_sha256", _validate_sha256_hex(self.previous_sha256, "previous_sha256"))
        object.__setattr__(self, "summary", _validate_nonempty_clean_str(self.summary, "summary", allow_spaces=True))
        cfg_fields = (
            self.target_employee,
            self.target_employee_id,
            self.previous_config_sha256,
            self.config_sha256,
        )
        if any(f is not None for f in cfg_fields):
            if not all(f is not None for f in cfg_fields):
                raise HireValidationError(
                    "TemplateChangeSpec target_employee, target_employee_id, previous_config_sha256, and config_sha256 must all be set together"
                )
            if not isinstance(self.target_employee, str) or not _VALID_SLUG_RE.fullmatch(self.target_employee):
                raise HireValidationError("target_employee slug must match ^[a-z0-9]{1,16}$")
            if self.target_employee in _RESERVED_EMPLOYEE_SLUGS:
                raise HireValidationError(f"target_employee slug {self.target_employee!r} is reserved")
            try:
                validate_safe_identifier(self.target_employee_id, "target_employee_id")
            except SigningError as exc:
                raise HireValidationError(str(exc), code=exc.code) from exc
            object.__setattr__(
                self,
                "previous_config_sha256",
                _validate_sha256_hex(self.previous_config_sha256, "previous_config_sha256"),
            )
            object.__setattr__(
                self,
                "config_sha256",
                _validate_sha256_hex(self.config_sha256, "config_sha256"),
            )
        if self.target_hire_seq is not None:
            if self.config_sha256 is None:
                raise HireValidationError("target_hire_seq requires targeted config fields")
            if type(self.target_hire_seq) is not int or self.target_hire_seq < 1:
                raise HireValidationError("target_hire_seq must be a positive integer")


@dataclass(frozen=True)
class VerifiedHireRecord:
    """Verified hire decision paired with its typed spec, effective chain state, and config verification."""

    spec: HireSpec
    envelope: dict[str, Any]
    effective_state: EffectiveDecisionState
    config_sha256_verified: bool
    armed_seq: int = 1
    effective_config_sha256: str = ""
    resumes: tuple[dict[str, Any], ...] = ()

    def __post_init__(self) -> None:
        if not self.effective_config_sha256:
            object.__setattr__(self, "effective_config_sha256", self.spec.config_sha256)


def _format_utc(epoch_seconds: int) -> str:
    return datetime.fromtimestamp(epoch_seconds, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _read_bytes_nofollow(
    path: Path,
    *,
    expected_owner_uid: int | None = None,
    max_mode: int = 0o640,
) -> bytes:
    flags = os.O_RDONLY | _O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise SigningError("unreadable_file", f"Cannot safely read {path}: {exc}") from exc
    wrapped = False
    try:
        assert_owner_owned_fd(fd, expected_owner_uid=expected_owner_uid, max_mode=max_mode, path_hint=path)
        with os.fdopen(fd, "rb") as fh:
            wrapped = True
            return fh.read()
    except OSError as exc:
        raise SigningError("unreadable_file", f"Cannot safely read {path}: {exc}") from exc
    finally:
        if not wrapped:
            try:
                os.close(fd)
            except OSError:
                pass


def build_hire_payload(spec: HireSpec) -> dict[str, Any]:
    """Build canonical unsigned `hire` payload dict (strictly float-free)."""
    return {
        "role": spec.role,
        "client": spec.client,
        "owner": spec.owner,
        "listed_people": list(spec.listed_people),
        "targets": list(spec.targets),
        "model": spec.model,
        "model_price_usd": spec.model_price_usd.to_payload_dict(),
        "monthly_budget_usd": decimal_to_str(spec.monthly_budget_usd),
        "tool_allowlist": list(spec.tool_allowlist),
        "config_sha256": spec.config_sha256,
        "role_pack_sha256": spec.role_pack_sha256,
        "probation_stage": spec.probation_stage,
    }


def build_template_change_payload(spec: TemplateChangeSpec) -> dict[str, Any]:
    """Build canonical unsigned `template_change` payload dict."""
    payload: dict[str, Any] = {
        "template_id": spec.template_id,
        "template_version": spec.template_version,
        "template_sha256": spec.template_sha256,
        "previous_sha256": spec.previous_sha256,
        "summary": spec.summary,
    }
    if spec.config_sha256 is not None:
        payload["target_employee"] = spec.target_employee
        payload["target_employee_id"] = spec.target_employee_id
        payload["previous_config_sha256"] = spec.previous_config_sha256
        payload["config_sha256"] = spec.config_sha256
        if spec.target_hire_seq is not None:
            payload["target_hire_seq"] = spec.target_hire_seq
    return payload


def hire_spec_from_envelope(envelope: dict[str, Any]) -> HireSpec:
    """Parse and strictly validate a `HireSpec` from a verified `hire` envelope."""
    validate_envelope_schema(envelope)
    if envelope.get("kind") != "hire":
        raise HireValidationError(f"Expected hire envelope, got {envelope.get('kind')!r}")
    payload = envelope["payload"]
    return HireSpec(
        employee=envelope["employee"],
        employee_id=envelope["employee_id"],
        role=payload["role"],
        client=payload["client"],
        owner=payload["owner"],
        listed_people=tuple(payload["listed_people"]),
        targets=tuple(payload["targets"]),
        model=payload["model"],
        model_price_usd=ModelPriceSpec.from_payload(payload["model_price_usd"]),
        monthly_budget_usd=Decimal(str(payload["monthly_budget_usd"])),
        tool_allowlist=tuple(payload["tool_allowlist"]),
        config_sha256=payload["config_sha256"],
        role_pack_sha256=payload["role_pack_sha256"],
        issued_at=int(envelope["issued_at"]),
        valid_until=int(envelope["valid_until"]),
        probation_stage=payload["probation_stage"],
    )


def render_hire_summary(
    spec: HireSpec,
    *,
    folders: Sequence[str] = (),
    programs: Sequence[str] = (),
    hosts: Sequence[str] = (),
    jobs: Sequence[str] = (),
    sandbox_mode: str = "employee (A3)",
) -> str:
    """Generate a plain-English pre-sign summary showing every grant before signing."""
    prices = spec.model_price_usd
    people_str = ", ".join(str(uid) for uid in spec.listed_people) if spec.listed_people else "(none)"
    targets_str = ", ".join(spec.targets)
    tools_str = ", ".join(spec.tool_allowlist) if spec.tool_allowlist else "(none — all tools denied)"
    lines = [
        f"Pre-Sign Employee Hire Summary: {spec.employee} ({spec.employee_id})",
        f"  Role:            {spec.role}",
        f"  Client / Owner:  client={spec.client} | owner={spec.owner}",
        f"  Autonomy stage:  {spec.probation_stage}",
        f"  Start date:      {_format_utc(spec.issued_at)} (epoch {spec.issued_at})",
        f"  End date:        {_format_utc(spec.valid_until)} (epoch {spec.valid_until})",
        f"  Model:           {spec.model}",
        (
            "  Model rates USD: "
            f"input=${decimal_to_str(prices.input)}/1M, "
            f"cached_input=${decimal_to_str(prices.cached_input)}/1M, "
            f"output=${decimal_to_str(prices.output)}/1M, "
            f"cache_write=${decimal_to_str(prices.cache_write)}/1M"
        ),
        f"  Monthly budget:  ${decimal_to_str(spec.monthly_budget_usd)} USD (fail-closed, auto-rearm off)",
        f"  Listed people:   {people_str} (numeric IDs only)",
        f"  Scoped targets:  {targets_str}",
        f"  Allowed tools:   {tools_str}",
        f"  Sandbox mode:    {sandbox_mode}",
    ]
    if folders:
        lines.append(f"  Folders:         {', '.join(folders)}")
    if programs:
        lines.append(f"  Allowed progs:   {', '.join(programs)}")
    if hosts is not None and hosts:
        lines.append(f"  Allowed hosts:   {', '.join(hosts)} (default-deny outside list)")
    else:
        lines.append("  Allowed hosts:   (none — default-deny all outbound hosts)")
    if jobs:
        lines.append(f"  Scheduled jobs:  {', '.join(jobs)}")
    lines.extend(
        [
            f"  config_sha256:   {spec.config_sha256}",
            f"  role_pack_sha256:{spec.role_pack_sha256}",
        ]
    )
    return "\n".join(lines)


def render_template_change_summary(spec: TemplateChangeSpec) -> str:
    """Generate a plain-English pre-sign summary for a template_change decision."""
    return "\n".join(
        [
            f"Pre-Sign Role Template Change: {spec.template_id} (version {spec.template_version})",
            f"  Summary:          {spec.summary}",
            f"  template_sha256:  {spec.template_sha256}",
            f"  previous_sha256:  {spec.previous_sha256}",
        ]
    )


def _resolve_owner_keys_path(signer: DecisionSigner, owner_keys_path: Path | None) -> Path | None:
    if owner_keys_path is not None:
        return Path(owner_keys_path)
    verifier = getattr(signer, "_verifier", None)
    keys_path = getattr(verifier, "_keys_path", None)
    return Path(keys_path) if keys_path is not None else None


def sign_and_write_hire(
    *,
    control_dir: Path,
    decisions_path: Path,
    signer: DecisionSigner,
    key_id: str,
    spec: HireSpec,
    owner_keys_path: Path | None = None,
    hire_json_path: Path | None = None,
    compiled_config_path: Path | None = None,
    offboarded_ids_path: Path | None = None,
    owner_uid: int | None = None,
    require_initial_probation: bool = True,
) -> VerifiedHireRecord:
    """Sign a hire decision, write `control/decisions.jsonl` and `control/hire.json`, and verify."""
    if require_initial_probation and spec.probation_stage != "probation":
        raise HireValidationError(
            f"Initial hire must start on 'probation' (got {spec.probation_stage!r})"
        )
    if offboarded_ids_path is not None and spec.employee_id in read_offboarded_ids(offboarded_ids_path):
        raise SigningError("offboarded_id", f"Employee ID {spec.employee_id!r} was permanently offboarded")

    resolved_keys_path = _resolve_owner_keys_path(signer, owner_keys_path)
    if resolved_keys_path is None:
        raise HireValidationError("owner_keys_path is required to verify signed hire decision")

    cfg_verified = False
    if compiled_config_path is not None:
        raw_cfg = _read_bytes_nofollow(compiled_config_path, expected_owner_uid=owner_uid, max_mode=0o640)
        actual_sha = hashlib.sha256(raw_cfg).hexdigest()
        if actual_sha != spec.config_sha256:
            raise HireValidationError(
                f"Compiled config SHA-256 mismatch: expected {spec.config_sha256}, got {actual_sha}",
                code="config_sha256_mismatch",
            )
        cfg_verified = True

    envelope = signer.append_decision(
        decisions_path,
        kind="hire",
        employee=spec.employee,
        employee_id=spec.employee_id,
        valid_until=spec.valid_until,
        payload=build_hire_payload(spec),
        key_id=key_id,
        now=spec.issued_at,
        offboarded_ids_path=offboarded_ids_path,
    )
    target_hire = hire_json_path if hire_json_path is not None else control_dir / "hire.json"
    _atomic_write_text(target_hire, json.dumps(envelope, indent=2, sort_keys=True) + "\n", mode=0o640)

    loaded = load_and_verify_hire(
        control_dir=control_dir,
        owner_keys_path=resolved_keys_path,
        decisions_path=decisions_path,
        hire_json_path=target_hire,
        config_path=compiled_config_path,
        offboarded_ids_path=offboarded_ids_path,
        expected_owner_uid=owner_uid,
        now=spec.issued_at,
        require_active=True,
        require_config_match=cfg_verified,
    )
    return loaded


def load_and_verify_hire(
    *,
    control_dir: Path,
    owner_keys_path: Path,
    decisions_path: Path | None = None,
    hire_json_path: Path | None = None,
    config_path: Path | None = None,
    template_decisions_path: Path | None = None,
    offboarded_ids_path: Path | None = None,
    records_dir: Path | None = None,
    expected_owner_uid: int | None = None,
    task_counter: Callable[[str, int], int] | None = None,
    owner_verified_tasks_completed: int | None = None,
    owner_verified_suspensions_since_hire: int | None = None,
    has_post_widening_suspension_or_failed_eval: bool = False,
    now: int | None = None,
    require_active: bool = True,
    require_config_match: bool = False,
) -> VerifiedHireRecord:
    """Fail-closed loader/verifier checking decisions.jsonl, hire.json, and optional config.toml."""
    d_path = decisions_path if decisions_path is not None else control_dir / "decisions.jsonl"
    h_path = hire_json_path if hire_json_path is not None else control_dir / "hire.json"

    verifier = DecisionVerifier(owner_keys_path, task_counter=task_counter)
    res, envelopes = verifier.load_and_verify_decisions_file(
        d_path,
        now=now,
        expected_owner_uid=expected_owner_uid,
    )
    if not res.ok:
        raise SigningError(res.code, res.detail)

    eff = verifier.evaluate_effective_state(
        envelopes,
        now=now,
        offboarded_ids_path=offboarded_ids_path,
        records_dir=records_dir,
        owner_verified_tasks_completed=owner_verified_tasks_completed,
        owner_verified_suspensions_since_hire=owner_verified_suspensions_since_hire,
        has_post_widening_suspension_or_failed_eval=has_post_widening_suspension_or_failed_eval,
    )
    if eff.latest_hire is None:
        raise SigningError("no_hire", "No verified hire decision found in decisions chain")
    if eff.status in ("offboarded", "error"):
        raise SigningError(eff.code or "invalid_state", eff.detail)
    if require_active and not eff.ok:
        raise SigningError(eff.code or "inactive_hire", eff.detail)

    try:
        hire_text = _read_text_nofollow(h_path, expected_owner_uid=expected_owner_uid, max_mode=0o640)
    except FileNotFoundError as exc:
        raise SigningError("missing_hire_json", f"Missing {h_path}") from exc
    try:
        hire_doc = json.loads(hire_text)
    except json.JSONDecodeError as exc:
        raise SigningError("corrupt_hire_json", f"Invalid JSON in {h_path}: {exc}") from exc

    _assert_no_floats(hire_doc)
    validate_envelope_schema(hire_doc)
    if hire_doc != eff.latest_hire:
        raise SigningError(
            "hire_mismatch",
            f"{h_path} does not match verified latest hire decision in {d_path}",
        )

    spec = hire_spec_from_envelope(hire_doc)

    hire_seq = int(hire_doc["seq"])
    expected_config_sha256 = spec.config_sha256
    if template_decisions_path is not None:
        emp_epochs = _extract_hire_epochs(envelopes)
        t_envs = load_and_verify_template_changes(
            decisions_path=template_decisions_path,
            owner_keys_path=owner_keys_path,
            expected_owner_uid=expected_owner_uid,
            target_employee_id=spec.employee_id,
            hire_epochs=emp_epochs,
            now=now,
        )
        for t_env in t_envs:
            t_issued = int(t_env["issued_at"])
            t_payload = t_env["payload"]
            t_hire_seq = t_payload.get("target_hire_seq")
            matches_epoch = (
                t_hire_seq == hire_seq if t_hire_seq is not None else t_issued >= spec.issued_at
            )
            if (
                matches_epoch
                and t_payload.get("target_employee") == spec.employee
                and t_payload.get("target_employee_id") == spec.employee_id
                and t_payload.get("config_sha256") is not None
                and t_payload.get("previous_config_sha256") == expected_config_sha256
            ):
                expected_config_sha256 = str(t_payload["config_sha256"])

    cfg_verified = False
    c_path = config_path if config_path is not None else (control_dir / "config.toml")
    if require_config_match or config_path is not None:
        try:
            raw_cfg = _read_bytes_nofollow(c_path, expected_owner_uid=expected_owner_uid, max_mode=0o640)
        except FileNotFoundError as exc:
            raise SigningError("missing_config_toml", f"Missing {c_path}") from exc
        actual_sha = hashlib.sha256(raw_cfg).hexdigest()
        if actual_sha != expected_config_sha256:
            raise SigningError(
                "config_sha256_mismatch",
                f"{c_path} SHA-256 ({actual_sha}) does not match signed hire config_sha256 ({expected_config_sha256})",
            )
        cfg_verified = True

    armed_seq = max(
        (int(e["seq"]) for e in envelopes if e.get("kind") in ("hire", "resume")),
        default=int(eff.latest_hire["seq"]),
    )
    resumes_after_hire = tuple(
        e for e in envelopes if int(e["seq"]) > hire_seq and e.get("kind") == "resume"
    )

    return VerifiedHireRecord(
        spec=spec,
        envelope=hire_doc,
        effective_state=eff,
        config_sha256_verified=cfg_verified,
        armed_seq=armed_seq,
        effective_config_sha256=expected_config_sha256,
        resumes=resumes_after_hire,
    )


def _extract_hire_epochs(
    envelopes: Sequence[dict[str, Any]],
) -> dict[str, list[tuple[int, int, str]]]:
    epochs: dict[str, list[tuple[int, int, str]]] = {}
    for env in envelopes:
        if env.get("kind") != "hire":
            continue
        emp_id = env.get("employee_id")
        payload = env.get("payload")
        if isinstance(emp_id, str) and isinstance(payload, dict) and payload.get("config_sha256"):
            epochs.setdefault(emp_id, []).append(
                (int(env["issued_at"]), int(env["seq"]), str(payload["config_sha256"]))
            )
    for emp_id in epochs:
        epochs[emp_id].sort(key=lambda item: (item[0], item[1]))
    return epochs


def _resolve_hire_epoch(
    epochs_by_emp: dict[str, Sequence[tuple[int, int, str]]] | None,
    emp_id: str | None,
    issued_at: int,
    *,
    target_hire_seq: int | None = None,
) -> tuple[tuple[str, int], int | None, str | None]:
    emp_epochs = (epochs_by_emp or {}).get(emp_id) if emp_id else None
    if target_hire_seq is not None:
        if emp_epochs:
            for _h_issued, h_seq, h_cfg in emp_epochs:
                if h_seq == target_hire_seq:
                    return ("seq", h_seq), h_seq, h_cfg
            raise SigningError(
                "template_chain_mismatch",
                f"target_hire_seq {target_hire_seq} does not match any verified hire for {emp_id!r}",
            )
        return ("seq", target_hire_seq), target_hire_seq, None
    if not emp_epochs:
        return ("none", -1), None, None
    matched_seq: int | None = None
    matched_cfg: str | None = None
    for h_issued, h_seq, h_cfg in emp_epochs:
        if h_issued <= issued_at:
            matched_seq = h_seq
            matched_cfg = h_cfg
    if matched_seq is None:
        return ("none", -1), None, None
    return ("seq", matched_seq), matched_seq, matched_cfg


def _verified_hire_epochs(
    employee_decisions_path: Path,
    *,
    owner_keys_path: Path,
    expected_owner_uid: int | None = None,
    now: int | None = None,
) -> dict[str, list[tuple[int, int, str]]]:
    verifier = DecisionVerifier(owner_keys_path)
    res, envs = verifier.load_and_verify_decisions_file(
        employee_decisions_path,
        now=now,
        expected_owner_uid=expected_owner_uid,
    )
    if not res.ok:
        raise SigningError(res.code, res.detail)
    return _extract_hire_epochs(envs)


def sign_template_change(
    *,
    decisions_path: Path,
    signer: DecisionSigner,
    key_id: str,
    spec: TemplateChangeSpec,
    owner_keys_path: Path | None = None,
    employee_decisions_path: Path | None = None,
    hire_epochs: dict[str, Sequence[tuple[int, int, str]]] | None = None,
    now: int | None = None,
    expected_owner_uid: int | None = None,
) -> dict[str, Any]:
    """Verify prior shared chain linkage and append a signed `template_change` decision."""
    resolved_keys_path = _resolve_owner_keys_path(signer, owner_keys_path)
    if resolved_keys_path is None:
        raise HireValidationError("owner_keys_path is required to verify template_change chain")

    eff_now = int(time.time()) if now is None else int(now)
    eff_epochs: dict[str, list[tuple[int, int, str]]] = {
        k: list(v) for k, v in (hire_epochs or {}).items()
    }
    if employee_decisions_path is not None and (
        employee_decisions_path.exists() or employee_decisions_path.is_symlink()
    ):
        emp_epochs = _verified_hire_epochs(
            employee_decisions_path,
            owner_keys_path=resolved_keys_path,
            expected_owner_uid=expected_owner_uid,
            now=eff_now,
        )
        for k, vals in emp_epochs.items():
            combined = eff_epochs.setdefault(k, [])
            combined.extend(vals)
            combined.sort(key=lambda item: (item[0], item[1]))

    try:
        target_epoch_key, target_epoch_seq, target_epoch_cfg = _resolve_hire_epoch(
            eff_epochs,
            spec.target_employee_id,
            eff_now,
            target_hire_seq=spec.target_hire_seq,
        )
    except SigningError as exc:
        raise HireValidationError(str(exc), code=exc.code) from exc

    eff_spec = (
        replace(spec, target_hire_seq=target_epoch_seq)
        if spec.target_hire_seq is None and target_epoch_seq is not None and spec.config_sha256 is not None
        else spec
    )

    existing: list[dict[str, Any]] = []
    if decisions_path.exists() or decisions_path.is_symlink():
        existing = load_and_verify_template_changes(
            decisions_path=decisions_path,
            owner_keys_path=resolved_keys_path,
            template_id=eff_spec.template_id,
            expected_owner_uid=expected_owner_uid,
            target_employee_id=eff_spec.target_employee_id,
            hire_epochs=eff_epochs,
            now=eff_now,
        )
    scoped = [
        e
        for e in existing
        if e["payload"].get("target_employee_id") == eff_spec.target_employee_id
        and (
            target_epoch_seq is None
            or _resolve_hire_epoch(
                eff_epochs,
                eff_spec.target_employee_id,
                int(e["issued_at"]),
                target_hire_seq=e["payload"].get("target_hire_seq"),
            )[0]
            == target_epoch_key
        )
    ]
    if scoped:
        prev_payload = scoped[-1]["payload"]
        prev_sha = prev_payload["template_sha256"]
        if eff_spec.previous_sha256 != prev_sha:
            raise HireValidationError(
                f"previous_sha256 ({eff_spec.previous_sha256}) does not match latest {eff_spec.template_id!r} template_sha256 ({prev_sha})",
                code="template_chain_mismatch",
            )
        if (
            eff_spec.config_sha256 is not None
            and prev_payload.get("config_sha256") is not None
            and eff_spec.previous_config_sha256 != prev_payload["config_sha256"]
        ):
            raise HireValidationError(
                f"previous_config_sha256 ({eff_spec.previous_config_sha256}) does not match latest {eff_spec.template_id!r} config_sha256 ({prev_payload['config_sha256']})",
                code="template_chain_mismatch",
            )
    elif (
        target_epoch_seq is not None
        and eff_spec.config_sha256 is not None
        and target_epoch_cfg is not None
        and target_epoch_cfg not in (eff_spec.previous_config_sha256, eff_spec.config_sha256)
    ):
        raise HireValidationError(
            f"previous_config_sha256 ({eff_spec.previous_config_sha256}) and config_sha256 ({eff_spec.config_sha256}) do not match active hire config_sha256 ({target_epoch_cfg})",
            code="template_chain_mismatch",
        )

    return signer.append_decision(
        decisions_path,
        kind="template_change",
        employee=None,
        employee_id=None,
        valid_until=None,
        payload=build_template_change_payload(eff_spec),
        key_id=key_id,
        now=eff_now,
    )


def load_and_verify_template_changes(
    *,
    decisions_path: Path,
    owner_keys_path: Path,
    template_id: str | None = None,
    expected_owner_uid: int | None = None,
    target_employee_id: str | None = None,
    hire_epochs: dict[str, Sequence[tuple[int, int, str]]] | None = None,
    now: int | None = None,
) -> list[dict[str, Any]]:
    """Fail-closed verifier for signed shared `template_change` decisions and hash linkage."""
    verifier = DecisionVerifier(owner_keys_path)
    res, envelopes = verifier.load_and_verify_decisions_file(
        decisions_path,
        now=now,
        expected_owner_uid=expected_owner_uid,
    )
    if not res.ok:
        raise SigningError(res.code, res.detail)

    last_sha_by_key: dict[tuple[str, str | None, tuple[str, int]], str] = {}
    last_cfg_by_key: dict[tuple[str, str | None, tuple[str, int]], str] = {}
    changes: list[dict[str, Any]] = []
    for env in envelopes:
        if env.get("kind") != "template_change":
            continue
        payload = env["payload"]
        tid = payload["template_id"]
        spec = TemplateChangeSpec(
            template_id=tid,
            template_version=payload["template_version"],
            template_sha256=payload["template_sha256"],
            previous_sha256=payload["previous_sha256"],
            summary=payload["summary"],
            target_employee=payload.get("target_employee"),
            target_employee_id=payload.get("target_employee_id"),
            previous_config_sha256=payload.get("previous_config_sha256"),
            config_sha256=payload.get("config_sha256"),
            target_hire_seq=payload.get("target_hire_seq"),
        )
        if (
            target_employee_id is not None
            and spec.target_employee_id is not None
            and spec.target_employee_id != target_employee_id
        ):
            continue
        epoch_key, epoch_seq, epoch_cfg = _resolve_hire_epoch(
            hire_epochs,
            spec.target_employee_id,
            int(env["issued_at"]),
            target_hire_seq=spec.target_hire_seq,
        )
        chain_key = (tid, spec.target_employee_id, epoch_key)
        if chain_key in last_sha_by_key:
            if spec.previous_sha256 != last_sha_by_key[chain_key]:
                raise SigningError(
                    "template_chain_mismatch",
                    f"Broken template previous_sha256 at seq {env['seq']} for {tid!r}",
                )
            if (
                spec.config_sha256 is not None
                and chain_key in last_cfg_by_key
                and spec.previous_config_sha256 != last_cfg_by_key[chain_key]
            ):
                raise SigningError(
                    "template_chain_mismatch",
                    f"Broken template previous_config_sha256 at seq {env['seq']} for {tid!r}",
                )
        elif (
            epoch_seq is not None
            and spec.config_sha256 is not None
            and epoch_cfg is not None
            and epoch_cfg not in (spec.previous_config_sha256, spec.config_sha256)
        ):
            raise SigningError(
                "template_chain_mismatch",
                f"Initial template previous_config_sha256/config_sha256 at seq {env['seq']} does not match hire baseline",
            )
        if spec.config_sha256 is not None:
            last_cfg_by_key[chain_key] = spec.config_sha256
        last_sha_by_key[chain_key] = spec.template_sha256
        if template_id is None or tid == template_id:
            changes.append(env)
    return changes
