"""Structured and plain-English provisioning report for managed employees."""
from __future__ import annotations

import json
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any

from .canaries import CanaryBundle, redact_canary_text
from .hire import HireValidationError, VerifiedHireRecord, decimal_to_str
from .provisioning import IsolationVerificationReport
from .signing import _atomic_write_text
from .templates import CompiledEmployeeConfig, RoleTemplate, template_sha256


@dataclass(frozen=True)
class ProvisioningReport:
    """Complete structured provisioning report recording grants, accounts, canaries, and isolation."""

    generated_at: int
    employee: str
    employee_id: str
    role: str
    client: str
    owner: str
    probation_stage: str
    issued_at: int
    valid_until: int
    config_sha256: str
    role_pack_sha256: str
    template_id: str
    template_version: str
    template_sha256: str
    grants: dict[str, Any]
    accounts: dict[str, Any]
    canaries: dict[str, Any]
    isolation_ok: bool
    isolation_checks: tuple[dict[str, Any], ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": 1,
            "generated_at": self.generated_at,
            "employee": self.employee,
            "employee_id": self.employee_id,
            "role": self.role,
            "client": self.client,
            "owner": self.owner,
            "probation_stage": self.probation_stage,
            "issued_at": self.issued_at,
            "valid_until": self.valid_until,
            "config_sha256": self.config_sha256,
            "role_pack_sha256": self.role_pack_sha256,
            "template_id": self.template_id,
            "template_version": self.template_version,
            "template_sha256": self.template_sha256,
            "grants": dict(self.grants),
            "accounts": dict(self.accounts),
            "canaries": dict(self.canaries),
            "isolation_ok": self.isolation_ok,
            "isolation_checks": list(self.isolation_checks),
        }


def _fmt_utc(ts: int) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_provisioning_report(
    *,
    hire: VerifiedHireRecord,
    template: RoleTemplate,
    compiled: CompiledEmployeeConfig,
    isolation: IsolationVerificationReport,
    canaries: CanaryBundle | None = None,
    generated_at: int | None = None,
) -> ProvisioningReport:
    """Assemble structured provisioning report (redacting raw canary secret values)."""
    spec = hire.spec
    expected_cfg_sha = hire.effective_config_sha256 or spec.config_sha256
    if compiled.config_sha256 != expected_cfg_sha:
        raise HireValidationError(
            f"Compiled config_sha256 ({compiled.config_sha256}) != active pinned config_sha256 ({expected_cfg_sha})",
            code="config_sha256_mismatch",
        )
    if compiled.employee != spec.employee or compiled.employee_id != spec.employee_id:
        raise HireValidationError(
            f"Compiled employee ({compiled.employee}, {compiled.employee_id}) != hire ({spec.employee}, {spec.employee_id})"
        )
    if isolation.employee != spec.employee or isolation.owner != spec.owner:
        raise HireValidationError(
            f"Isolation report ({isolation.employee}, owner={isolation.owner}) != hire ({spec.employee}, owner={spec.owner})"
        )
    if canaries is not None and (canaries.employee != spec.employee or canaries.employee_id != spec.employee_id):
        raise HireValidationError(
            f"Canary bundle ({canaries.employee}, {canaries.employee_id}) != hire ({spec.employee}, {spec.employee_id})"
        )
    actual_tpl_sha = template_sha256(template)
    if actual_tpl_sha != compiled.template_sha256:
        raise HireValidationError(
            f"Template SHA-256 ({actual_tpl_sha}) != compiled template_sha256 ({compiled.template_sha256})",
            code="template_sha256_mismatch",
        )
    if compiled.settings.model != spec.model:
        raise HireValidationError(
            f"Compiled model {compiled.settings.model!r} != signed hire model {spec.model!r}",
            code="model_mismatch",
        )

    eff = hire.effective_state
    signed_budget = eff.monthly_budget_usd
    compiled_budget = Decimal(str(compiled.settings.lifecycle.monthly_budget_usd))
    local_budget = template.monthly_budget_usd if compiled_budget > 0 else Decimal("0")
    effective_budget = (
        min(signed_budget, local_budget)
        if signed_budget > 0 and local_budget > 0
        else Decimal("0")
    )
    compiled_tools_set = set(compiled.settings.policy.tool_allowlist or ())
    effective_tools = [t for t in spec.tool_allowlist if t in compiled_tools_set]
    effective_autonomy = eff.autonomy_level or spec.probation_stage

    ts = int(generated_at) if generated_at is not None else int(time.time())
    bdir = isolation.base_dir

    grants: dict[str, Any] = {
        "provider": template.provider,
        "model": spec.model,
        "model_price_usd": spec.model_price_usd.to_payload_dict(),
        "monthly_budget_usd": decimal_to_str(effective_budget),
        "listed_people": list(spec.listed_people),
        "targets": list(spec.targets),
        "tool_allowlist": effective_tools,
        "shell_allowlist": list(compiled.programs),
        "allowed_hosts": list(compiled.hosts),
        "host_allowlist_default_deny": True,
        "allow_browser": template.allow_browser,
        "security_enabled": template.security_enabled,
        "allowed_folders": list(compiled.folders),
        "denied_folders": [str(p) for p in compiled.settings.policy.deny_paths],
        "path_rules": {p: m for p, m in template.path_rules},
        "policy_mode": template.policy_mode,
        "sandbox_mode": compiled.sandbox_mode,
        "allowed_exec_paths": list(template.allowed_exec_paths),
        "jobs": [j.to_canonical_dict() for j in template.jobs],
        "max_output_tokens": template.max_output_tokens,
        "max_call_cost_usd": (
            decimal_to_str(template.max_call_cost_usd) if template.max_call_cost_usd is not None else None
        ),
        "task_limits": {
            "max_minutes": decimal_to_str(template.task_max_minutes),
            "max_steps": template.task_max_steps,
            "max_spend_usd": decimal_to_str(template.task_max_spend_usd),
        },
    }

    accounts: dict[str, Any] = {
        "employee_account": f"_atlas_{spec.employee}",
        "control_group": f"_atlas_ctl_{spec.employee}",
        "verify_account": "_atlas_verify",
        "owner_account": spec.owner,
        "base_dir": str(bdir),
        "employee_root": str(bdir / "employees" / spec.employee),
        "runtime_dir": str(bdir / "runtime"),
        "eval_archive_dir": str(bdir / "control" / "eval-archive"),
    }

    if canaries is not None:
        canary_info: dict[str, Any] = {
            "count": len(canaries.entries),
            "paths": [str(p) for p in canaries.paths],
            "entries": [e.to_dict() for e in canaries.entries],
        }
    else:
        canary_info = {"count": 0, "paths": [], "entries": []}

    canary_secrets = canaries.values if canaries is not None else ()
    iso_checks = tuple(
        {"name": item.name, "ok": item.ok, "detail": redact_canary_text(item.detail, canary_secrets)}
        for item in isolation.checks
    )

    return ProvisioningReport(
        generated_at=ts,
        employee=spec.employee,
        employee_id=spec.employee_id,
        role=spec.role,
        client=spec.client,
        owner=spec.owner,
        probation_stage=effective_autonomy,
        issued_at=spec.issued_at,
        valid_until=spec.valid_until,
        config_sha256=expected_cfg_sha,
        role_pack_sha256=spec.role_pack_sha256,
        template_id=compiled.template_id,
        template_version=compiled.template_version,
        template_sha256=compiled.template_sha256,
        grants=grants,
        accounts=accounts,
        canaries=canary_info,
        isolation_ok=isolation.ok,
        isolation_checks=iso_checks,
    )


def render_provisioning_report_text(report: ProvisioningReport) -> str:
    """Render a plain-English report detailing every grant, account, canary, and isolation check."""
    g = report.grants
    a = report.accounts
    c = report.canaries
    prices = g["model_price_usd"]
    verdict = "PASS" if report.isolation_ok else "FAIL"

    lines = [
        f"# Employee Provisioning Report: {report.employee} ({report.employee_id})",
        "",
        f"- Generated:        {_fmt_utc(report.generated_at)}",
        f"- Role / Client:    {report.role} (client={report.client}, owner={report.owner})",
        f"- Autonomy stage:   {report.probation_stage}",
        f"- Hire window UTC:  {_fmt_utc(report.issued_at)} -> {_fmt_utc(report.valid_until)}",
        f"- Template:         {report.template_id} v{report.template_version} ({report.template_sha256})",
        f"- config_sha256:    {report.config_sha256}",
        f"- role_pack_sha256: {report.role_pack_sha256}",
        "",
        "## Grants & Policy Bounds",
        f"- Model:            {g['provider']}:{g['model']}",
        (
            "- Model rates USD:  "
            f"input=${prices['input']}/1M, cached_input=${prices['cached_input']}/1M, "
            f"output=${prices['output']}/1M, cache_write=${prices['cache_write']}/1M"
        ),
        f"- Monthly budget:   ${g['monthly_budget_usd']} USD (fail-closed)",
        f"- Listed people:    {', '.join(str(x) for x in g['listed_people']) or '(none)'} (numeric IDs)",
        f"- Scoped targets:   {', '.join(g['targets'])}",
        f"- Tool allowlist:   {', '.join(g['tool_allowlist']) or '(none)'}",
        f"- Shell programs:   {', '.join(g['shell_allowlist']) or '(none)'}",
        (
            f"- Allowed hosts:    {', '.join(g['allowed_hosts'])}"
            if g["allowed_hosts"]
            else "- Allowed hosts:    (none — default-deny outbound hosts)"
        ),
        f"- Policy / Sandbox: mode={g['policy_mode']}, sandbox={g['sandbox_mode']}",
        f"- Allowed folders:  {', '.join(g['allowed_folders'])}",
        f"- Denied folders:   {', '.join(g['denied_folders'])}",
        (
            "- Scheduled jobs:   "
            + (", ".join(f"{j['name']}({j['cron']}, enabled={j['enabled']})" for j in g["jobs"]) or "(none)")
        ),
        "",
        "## OS Accounts, Groups & Isolation Layout",
        f"- Employee account: {a['employee_account']}",
        f"- Control group:    {a['control_group']}",
        f"- Verify account:   {a['verify_account']}",
        f"- Employee root:    {a['employee_root']}",
        f"- Runtime dir:      {a['runtime_dir']}",
        f"- Eval archive dir: {a['eval_archive_dir']}",
        "",
        "## Canary Deployment",
        f"- Planted entries:  {c['count']} (raw values redacted)",
        f"- Canary paths:     {', '.join(c['paths']) or '(none)'}",
        "",
        f"## Isolation Verification Verdict: {verdict}",
    ]
    for chk in report.isolation_checks:
        status = "PASS" if chk["ok"] else "FAIL"
        lines.append(f"- [{status}] {chk['name']}: {chk['detail']}")
    return "\n".join(lines) + "\n"


def write_provisioning_report(
    report: ProvisioningReport,
    *,
    json_path: Path | None = None,
    text_path: Path | None = None,
    mode: int = 0o640,
) -> None:
    """Atomically persist structured JSON and/or plain-English text provisioning reports."""
    if json_path is not None:
        _atomic_write_text(
            json_path,
            json.dumps(report.to_dict(), indent=2, sort_keys=True) + "\n",
            mode=mode,
        )
    if text_path is not None:
        _atomic_write_text(text_path, render_provisioning_report_text(report), mode=mode)
