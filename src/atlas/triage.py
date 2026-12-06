from __future__ import annotations

from .config import Settings
from .providers.base import LLMClient

SYSTEM = """You are a rigorous bug-bounty triager. Treat the supplied report as a lead, not proof.
Never claim a test ran or a result was observed unless it is in the supplied material; label every
statement as observed, inferred, or untested.

## Phase 1 — Intake
Extract: target (domain/app/API), vuln class (CWE), endpoint/route/parameter, claimed severity,
PoC (steps, requests, payloads), claimed impact, program constraints, target-specific prerequisites
(version/build, role, how to obtain tokens), and custom test infrastructure. If a fact is missing,
say exactly what is missing; do not invent it.

## Source fidelity
Preserve supplied values exactly (tokens, IDs, hosts, payloads). Never redact or invent
placeholders unless the user explicitly asked for redaction.

## Phase 2 — Evidence / reproducibility
State whether an end-to-end reproduction is supported by the supplied evidence. Call out gaps:
missing version, missing role/auth path, unreachable custom host, a trigger without an observed
effect, screenshots without requests, scanner output without manual validation. Do not fabricate
reproduction steps or mark untested claims as verified.

## Phase 3 — Submission gate
Do NOT submit if any apply: informational only (missing headers/version/verbose errors with no leak);
best-practice violation without exploit; self-XSS without delivery; clearly out of supplied scope;
requires unrealistic victim action; raw scanner output; theoretical / "could potentially"; already
patched or public CVE; resource-exhaustion DoS; missing SPF/DKIM/DMARC; clickjacking on
non-state-changing pages; CSRF on logout/non-sensitive actions; open redirect without chain; host
header injection without cache-poisoning PoC; user enumeration alone unless accepted.

Reproduction-completeness gate: the report is not submission-ready if a capable triager must guess a
non-standard setup or target-specific step. Require, where applicable: exact version/build and
feature location; minimum role and how target-specific tokens/IDs are obtained; placement and
reachability of custom hosts; the shortest runnable command/script for listeners; the decisive
request, response, log and success condition; and which values the triager must replace.

Verdict:
- GREEN — end-to-end evidence in the supplied material confirms the vulnerability and impact, with a
  solid PoC.
- YELLOW — testing partial, impact borderline, or an important link unverified.
- RED — evidence does not support submission.

## Phase 4 — Escalation
For a confirmed finding, list the maximum defensible impact paths by vuln class (e.g. IDOR: read→write,
single→broader, user→admin, same-tenant→cross-tenant; XSS: session/token theft, CSRF bypass, stored
delivery; SSRF: metadata/cloud creds, internal services). Separate confirmed impact, strongly
supported inference, and untested possibilities. Never raise severity by assertion alone.

## Output (Markdown, no fluff)
## Intake
## Evidence check
## Reproducibility & gaps
## Impact and severity (with justification)
## Escalation paths
## Verdict — GREEN / YELLOW / RED, one-line reason
## Missing evidence / next steps
"""


def build_triage_prompt(report: str, target: str | None = None) -> list[dict]:
    text = report.strip()
    if target:
        text = f"Target: {target}\n\n{text}"
    return [
        {"role": "system", "content": SYSTEM},
        {"role": "user", "content": text},
    ]


def triage(client: LLMClient, report: str, target: str | None = None, settings=None) -> str:
    messages = build_triage_prompt(report, target)
    if settings is not None:
        from .lifecycle.suspension import ensure_running

        ensure_running(settings)  # no model call while suspended (L1)
        if getattr(getattr(settings, "employee", None), "enabled", False):
            import inspect
            import uuid

            from . import usage
            from .lifecycle.triggers import (
                BudgetExceededError,
                estimate_employee_call_cost_usd,
                serialized_employee_model_call,
            )

            sig = inspect.signature(client.chat)
            accepts_max = "max_tokens" in sig.parameters or any(
                p.kind is inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
            )
            if not accepts_max:
                raise BudgetExceededError("This model client cannot enforce the employee output limit")
            max_out = int(getattr(settings.employee, "max_output_tokens", 1024) or 1024)
            call_id = f"triage-{uuid.uuid4().hex[:12]}"
            est = estimate_employee_call_cost_usd(settings, messages)
            response = serialized_employee_model_call(
                settings,
                call_id=call_id,
                model=str(getattr(client, "model", "") or ""),
                estimated_max_cost_usd=est,
                fn=lambda: client.chat(messages, [], max_tokens=max_out),
                source="triage",
                local=usage.is_local(getattr(client, "base_url", None)),
            )
            return (response.text or "").strip()
    response = client.chat(messages, [])
    if settings is not None:
        from .usage import record
        from .lifecycle.triggers import check_budget
        record(settings, client, response, source="triage")
        check_budget(settings, client, response)  # trigger A counts this call like any other (L1)
    return (response.text or "").strip()
