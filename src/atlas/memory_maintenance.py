from __future__ import annotations

import difflib
import hashlib
import unicodedata
from datetime import date, timedelta
from pathlib import Path

from . import job_approvals
from .config import Settings
from .providers.base import LLMClient

MAX_NOTES_CHARS = 20000
MAX_CURRENT_CHARS = 12000
HEADER = "# MEMORY.md — Long-Term Memory"

#: A distilled proposal may not exceed 64 KiB (the same cap as SKILL.md).
MAX_PROPOSAL_BYTES = 64 * 1024

#: Unattended runs stage the proposal here (next to MEMORY.md) instead of
#: writing it; applying it needs a job approval. Protected (see
#: ``policy._protected_paths``): fs_*/shell can never write it, so the model
#: cannot plant a proposal and get it approved.
PROPOSAL_FILENAME = "MEMORY.proposed.md"

#: Tool name and record kind for the job approval that gates an apply.
MEMORY_APPLY_TOOL = "memory_apply"
MEMORY_PROPOSAL_KIND = "memory_proposal"


class MemoryProposalError(ValueError):
    """Distilled text that must never reach MEMORY.md, with the reason."""


def recent_notes(workspace: Path, days: int = 7) -> str:
    memory_dir = Path(workspace) / "memory"
    chunks: list[str] = []
    for delta in range(max(1, days)):
        day = date.today() - timedelta(days=delta)
        path = memory_dir / f"{day.isoformat()}.md"
        if path.exists():
            chunks.append(f"## {day.isoformat()}\n{path.read_text(encoding='utf-8', errors='ignore')[:8000]}")
    return "\n\n".join(chunks)


def build_prompt(settings: Settings, notes: str) -> list[dict]:
    current = ""
    if settings.memory_file.exists():
        current = settings.memory_file.read_text(encoding="utf-8", errors="ignore")[:MAX_CURRENT_CHARS]
    system = (
        "You maintain the long-term memory file for a personal assistant. Merge durable facts, "
        "preferences, decisions, and recurring context from the recent daily notes into the "
        "existing memory. Keep it concise and organized under short headings. Never include "
        "secrets, credentials, tokens, or transient chatter. "
        f"Return ONLY the new file contents in Markdown, starting with '{HEADER}'."
    )
    from .memory_never import instruction_lines
    blocked = instruction_lines(settings)
    if blocked:
        system += "\nDo not include these lines:\n" + "\n".join(blocked)
    user = (
        f"Existing memory:\n{current or '(empty)'}\n\n"
        f"Recent daily notes:\n{notes[:MAX_NOTES_CHARS]}"
    )
    return [
        {"role": "system", "content": system},
        {"role": "user", "content": user},
    ]


def distill(client: LLMClient, settings: Settings, days: int = 7) -> str | None:
    from .lifecycle.suspension import ensure_running
    ensure_running(settings)  # no model call while suspended (L1)
    if getattr(getattr(settings, "employee", None), "enabled", False) and int(settings.memory.note_days) <= 0:
        return None
    notes = recent_notes(settings.workspace, days)
    if not notes.strip():
        return None
    messages = build_prompt(settings, notes)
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
        call_id = f"memory-{uuid.uuid4().hex[:12]}"
        est = estimate_employee_call_cost_usd(settings, messages)
        response = serialized_employee_model_call(
            settings,
            call_id=call_id,
            model=str(getattr(client, "model", "") or ""),
            estimated_max_cost_usd=est,
            fn=lambda: client.chat(messages, [], max_tokens=max_out),
            source="memory",
            local=usage.is_local(getattr(client, "base_url", None)),
        )
    else:
        response = client.chat(messages, [])
        from .usage import record
        from .lifecycle.triggers import check_budget
        record(settings, client, response, source="memory")
        check_budget(settings, client, response)  # trigger A counts this call like any other (L1)
    ensure_running(settings)  # suspended while the model answered: nothing is written or proposed
    text = (response.text or "").strip()
    return text or None


def _control_char(text: str) -> str | None:
    """The first Cc/Cf control character in ``text`` (except newline/tab), or None."""
    for char in text:
        if char in ("\n", "\t"):
            continue
        if unicodedata.category(char) in ("Cc", "Cf"):
            return char
    return None


def prepare_proposal(text: str) -> str:
    """Normalize distilled output to writable form, validating it first.

    The proposal must be non-empty, start with the header, fit in 64 KB,
    and hold no NUL or Cc/Cf control characters except ``\\n`` and ``\\t``.
    Raises :class:`MemoryProposalError` with the reason; callers save
    nothing then.
    """
    proposal = text.rstrip() + "\n"
    if not proposal.strip():
        raise MemoryProposalError("the proposal is empty")
    if not proposal.startswith(HEADER):
        raise MemoryProposalError(
            f"the proposal must start with the header {HEADER!r}"
        )
    size = len(proposal.encode("utf-8"))
    if size > MAX_PROPOSAL_BYTES:
        raise MemoryProposalError(f"the proposal is {size} bytes (max 64 KB)")
    bad = _control_char(proposal)
    if bad is not None:
        raise MemoryProposalError(
            "the proposal must not contain control characters "
            f"(found U+{ord(bad):04X})"
        )
    return proposal


def proposal_diff(current: str, proposal: str) -> str:
    """The unified diff of MEMORY.md against the proposal (the approval preview)."""
    return "\n".join(
        difflib.unified_diff(
            current.splitlines(),
            proposal.splitlines(),
            fromfile="MEMORY.md",
            tofile=PROPOSAL_FILENAME,
            lineterm="",
        )
    )


def added_lines(diff: str) -> list[str]:
    """The added lines a memory card lists, in the order the card shows them.

    A line that starts with ``+`` (and not ``+++``) is an addition. A leading
    bullet is removed, a heading is skipped, and a repeated original line is
    listed once. The server numbers this list and sends each number with that
    line's own masked label. The card keeps those numbers: it does not drop
    a line because its label matches another, and it does not renumber.
    The text is taken from the suggestion file, never from the masked label.
    Must never treat a heading as a line that can be ticked, and must never
    drop a line that is not an addition.
    """
    found: list[str] = []
    for raw in diff.split("\n"):
        if not raw.startswith("+") or raw.startswith("+++"):
            continue
        text = raw[1:].strip()
        if text[:1] in "-*•":
            text = text[1:].strip()
        if not text or text.startswith("#"):
            continue
        if text not in found:
            found.append(text)
    return found


def proposal_path(settings: Settings) -> Path:
    return settings.workspace / PROPOSAL_FILENAME


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _read_current(settings: Settings) -> tuple[str, str | None]:
    """The current MEMORY.md text plus its SHA-256 (None when absent)."""
    memory = settings.memory_file
    if not memory.exists():
        return "", None
    try:
        text = memory.read_text(encoding="utf-8", errors="ignore")
    except OSError as exc:
        raise MemoryProposalError(f"cannot read MEMORY.md: {exc}") from exc
    return text, _sha256(text)


def propose_unattended(settings: Settings, proposal: str) -> str:
    """Stage a validated proposal and raise a job approval for it.

    Writes MEMORY.proposed.md and raises an approval whose preview is the
    full diff; never touches MEMORY.md. Returns the approval id. This is the
    entry point for ``--unattended`` and for any scheduler/heartbeat path
    that runs maintenance.
    """
    from .lifecycle.suspension import ensure_running
    ensure_running(settings)  # nothing is staged while Atlas is suspended (L1)
    current, memory_sha = _read_current(settings)
    from .memory_never import drop_blocked_additions
    proposal = drop_blocked_additions(settings, current, proposal)
    path = proposal_path(settings)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(proposal, encoding="utf-8", newline="")
    diff = proposal_diff(current, proposal)
    # Numbers come from the original added lines. Each label is masked on its
    # own when the approval is stored, so two secrets that mask the same keep
    # two numbers.
    memory_lines = [
        {"n": index, "label": text}
        for index, text in enumerate(added_lines(diff))
    ]
    return job_approvals.request(
        settings,
        MEMORY_APPLY_TOOL,
        {},
        "apply the proposed MEMORY.md update",
        settings.approval_timeout,
        preview=diff,
        extra={
            "kind": MEMORY_PROPOSAL_KIND,
            "proposal_sha256": _sha256(proposal),
            "memory_sha256": memory_sha,
            "memory_lines": memory_lines,
        },
    )


def settle_proposal_approval(
    settings: Settings, record: dict, decision: str
) -> str | None:
    """Apply or discard a memory proposal after its job approval resolves.

    Non-memory records are ignored (None). On allow, the proposal is applied
    only if its SHA-256 still matches the recorded one and MEMORY.md hasn't
    changed since; otherwise nothing is applied and the reason is returned.
    On deny the proposal file is deleted. Returns None when settled.
    """
    if record.get("kind") != MEMORY_PROPOSAL_KIND:
        return None
    path = proposal_path(settings)
    if decision == "deny":
        path.unlink(missing_ok=True)
        return None
    try:
        proposal = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return "the proposal file is gone; re-run maintain-memory"
    except (OSError, UnicodeDecodeError) as exc:
        return f"cannot read the proposal file: {exc}"
    if _sha256(proposal) != record.get("proposal_sha256"):
        return "the proposal changed since it was raised; refusing to apply"
    try:
        _current, memory_sha = _read_current(settings)
    except MemoryProposalError as exc:
        return str(exc)
    if memory_sha != record.get("memory_sha256"):
        return "MEMORY.md changed since the proposal was raised; refusing to apply"
    from .lifecycle.suspension import Suspended
    try:
        save(settings, proposal)
    except Suspended:  # suspended a moment after you allowed it: MEMORY.md stays as it was
        return "Atlas was suspended before the change was made; nothing was written"
    path.unlink(missing_ok=True)
    return None


SUSPENDED_REFUSAL = "Atlas is suspended; resume it before allowing anything."


def remember_and_deny(settings: Settings, approval_id: str, lines: list[str], digest: str) -> str:
    """Save the ticked lines and deny that memory proposal, or change neither.

    ``lines`` are indexes into the suggestion's added lines, and ``digest``
    is that suggestion's own digest. The text is read from the suggestion
    file, never from the card. A digest that does not match the file, or a
    line that is not one of those indexes, is refused and the approval stays
    pending.

    The approval lock is held across the check and the decision. The list's
    own lock is held across its read and write. Refuses a line that is too
    long, a list that is already full, or a list file that cannot be read,
    and then leaves the approval pending.

    Returns ``ok``, ``missing``, ``wrong`` or ``stale``. Must never store
    text that arrived on the card, must never save a line when the decision
    does not stick, and must never deny the approval when a line is refused.
    """
    from .memory_never import NeverError, add_lines

    def save(record: dict) -> None:
        if not isinstance(digest, str) or not digest or digest != record.get("proposal_sha256"):
            raise NeverError("That suggestion has changed. Look at it again.")
        path = proposal_path(settings)
        try:
            proposal = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            raise NeverError("That suggestion is no longer available.") from exc
        if _sha256(proposal) != digest:
            raise NeverError("That suggestion has changed. Look at it again.")
        try:
            current, memory_sha = _read_current(settings)
        except MemoryProposalError as exc:
            raise NeverError("That suggestion is no longer available.") from exc
        if memory_sha != record.get("memory_sha256"):
            raise NeverError("That suggestion has changed. Look at it again.")
        added = added_lines(proposal_diff(current, proposal))
        chosen: list[str] = []
        seen: set[int] = set()
        if not lines:
            raise NeverError("Choose a line from this suggestion.")
        for raw in lines:
            text = str(raw).strip()
            # Plain ASCII digits only. A superscript digit is a digit in
            # Unicode and would raise when turned into a number.
            if not text.isascii() or not text.isdigit():
                raise NeverError("Choose a line from this suggestion.")
            index = int(text)
            if index in seen:
                continue
            if index >= len(added):
                raise NeverError("Choose a line from this suggestion.")
            seen.add(index)
            chosen.append(added[index])
        if not chosen:
            raise NeverError("Choose a line from this suggestion.")
        add_lines(settings, chosen)

    outcome = job_approvals.complete_pending(
        settings, approval_id, "deny", kind=MEMORY_PROPOSAL_KIND, before=save)
    if outcome == "ok":
        record = job_approvals.get(settings, approval_id) or {}
        settle_proposal_approval(settings, record, "deny")
    return outcome


def resolve_proposal_approval(
    settings: Settings, approval_id: str, decision: str
) -> tuple[bool, str | None]:
    """Resolve a job approval, settling a memory proposal when it is one.

    Returns ``(resolved, refusal)``: refusal is None unless an allowed
    memory proposal could not be applied. Every surface (CLI, Telegram)
    settles through here so none can skip the hash checks.
    """
    from .lifecycle.suspension import is_suspended
    if decision == "allow" and is_suspended(settings):
        return False, SUSPENDED_REFUSAL
    if not job_approvals.resolve(settings, approval_id, decision):
        return False, None
    record = job_approvals.get(settings, approval_id) or {}
    return True, settle_proposal_approval(settings, record, decision)


def save(settings: Settings, text: str) -> Path:
    from .lifecycle.suspension import ensure_running
    ensure_running(settings)  # MEMORY.md isn't changed while Atlas is suspended (L1)
    path = settings.memory_file
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text.rstrip() + "\n", encoding="utf-8", newline="")
    return path
