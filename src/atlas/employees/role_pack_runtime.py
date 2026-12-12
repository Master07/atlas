"""Finding the running employee's role pack, bound to its hire (E7).

One job: give the prompt builder and the playbook store the exact pack the employee was hired with.
The pack is read from the same owner-controlled control folder, with the same owner keys, that the
pre-action gate uses, and must have the manifest SHA-256 named by the newest hire in the verified
decision chain. Anything else raises `RolePackError`.

What this module must never do: load a pack the hire doesn't name, trust a path from settings
over the resolved owner guard, or fall back to an unverified pack.
"""
from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from .role_pack import VerifiedRolePack, verify_and_load_role_pack
from .role_pack_tree import RolePackError


def employee_role_pack_dir(settings: Any) -> Path | None:
    """`<control_dir>/role-pack` for an enabled employee, else None (for display and store roots)."""
    emp = getattr(settings, "employee", None)
    if emp is None or not getattr(emp, "enabled", False):
        return None
    if getattr(emp, "control_dir", None) is not None:
        return Path(emp.control_dir) / "role-pack"
    if getattr(emp, "employee_root", None) is not None:
        return Path(emp.employee_root) / "control" / "role-pack"
    return Path(settings.state_dir) / "role-pack"


def hired_role_pack_sha256(
    control_dir: Path,
    *,
    owner_keys_path: Path,
    expected_owner_uid: int | None = None,
    now: int | None = None,
) -> str:
    """The `role_pack_sha256` of the newest hire in `<control_dir>/decisions.jsonl`, signature-checked."""
    from .signing import DecisionVerifier

    ts = int(time.time()) if now is None else int(now)
    verifier = DecisionVerifier(Path(owner_keys_path))
    res, chain = verifier.load_and_verify_decisions_file(
        Path(control_dir) / "decisions.jsonl", now=ts, expected_owner_uid=expected_owner_uid
    )
    if not res.ok:
        raise RolePackError(f"the hire decisions could not be verified ({res.code}): {res.detail}",
                            code="role_pack_no_hire")
    hires = [env for env in chain if env.get("kind") == "hire"]
    sha = str(((hires[-1].get("payload") or {}).get("role_pack_sha256")) or "") if hires else ""
    if not sha:
        raise RolePackError("no signed hire names a role pack", code="role_pack_no_hire")
    return sha


def load_hired_role_pack(settings: Any, *, now: int | None = None) -> VerifiedRolePack:
    """Verify and load the running employee's installed pack: the one its signed hire names."""
    from .runtime_guard import resolve_employee_guard

    if not getattr(getattr(settings, "employee", None), "enabled", False):
        raise RolePackError("role packs are only for employees", code="role_pack_missing")
    guard = resolve_employee_guard(settings)
    if guard is None or guard.owner_keys_path is None:
        raise RolePackError("owner keys are not available to verify the role pack", code="owner_keys_missing")
    ts = int(time.time()) if now is None else int(now)
    control_dir = Path(guard.control_dir)
    sha = hired_role_pack_sha256(control_dir, owner_keys_path=guard.owner_keys_path,
                                 expected_owner_uid=guard.expected_owner_uid, now=ts)
    return verify_and_load_role_pack(
        control_dir / "role-pack",
        owner_keys_path=guard.owner_keys_path,
        expected_owner_uid=guard.expected_owner_uid,
        expected_manifest_sha256=sha,
        now=ts,
        mounted=True,
    )


_PRIVILEGED_ROLES = frozenset({"system", "developer"})


def check_employee_system_prompt(messages: Any, pack: VerifiedRolePack) -> None:
    """Refuse a model request whose instructions aren't led by the signed static prompt (E7).

    The broker calls this on every employee model call. The request must hold exactly one
    system message, first, and it must start with `employee_static_prompt(pack)` (Atlas's employee
    instructions, then the role pack). Any other system or developer message, anywhere, is refused:
    an employee can't drop the owner's rules, replace them, or add a second set.
    """
    from .role_pack import employee_static_prompt

    if not isinstance(messages, list) or not messages:
        raise RolePackError("the model request holds no messages", code="prompt_mismatch")
    privileged = [i for i, m in enumerate(messages) if not isinstance(m, dict) or m.get("role") in _PRIVILEGED_ROLES]
    if privileged != [0] or messages[0].get("role") != "system":
        raise RolePackError("the model request must hold exactly one system message, first", code="prompt_mismatch")
    content = messages[0].get("content")
    static = employee_static_prompt(pack)
    if not isinstance(content, str) or not (content == static or content.startswith(static + "\n\n")):
        raise RolePackError("the system message doesn't start with the signed employee instructions and role pack",
                            code="prompt_mismatch")
