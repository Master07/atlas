"""Test support: install a real, owner-signed role pack for hand-built employee hires (E7).

Tests that build a hire record by hand use this instead of a made-up `role_pack_sha256`, so the
pre-action gate's role-pack check runs for real in every employee test.
"""
from __future__ import annotations

import shutil
import tempfile
from pathlib import Path
from typing import Any

from atlas.employees.role_pack_install import default_role_pack_source, install_role_pack, stage_signed_role_pack
from atlas.employees.templates import JUNO_PILOT_TEMPLATE


def install_signed_test_pack(
    control_dir: Path,
    *,
    key_store: Any,
    owner_keys_path: Path,
    key_id: str,
    now: int | None = None,
) -> str:
    """Sign the checkout's `role-packs/juno` with the test owner key, install it at
    `<control_dir>/role-pack`, and return its manifest SHA-256 for the hire record."""
    control_dir = Path(control_dir)
    control_dir.mkdir(parents=True, exist_ok=True)
    control_dir.chmod(0o750)  # as provisioning makes it; an installed pack refuses anything looser
    staging_root = Path(tempfile.mkdtemp(prefix="test-role-pack-"))
    try:
        staged = staging_root / "pack"
        staged.mkdir(mode=0o755)
        pack = stage_signed_role_pack(
            default_role_pack_source("juno"), staged, pack_id="juno",
            version=JUNO_PILOT_TEMPLATE.template_version, role=JUNO_PILOT_TEMPLATE.role,
            tools=list(JUNO_PILOT_TEMPLATE.tool_allowlist), key_store=key_store,
            owner_keys_path=owner_keys_path, key_id=key_id, now=now,
        )
        install_role_pack(staged, control_dir / "role-pack", owner_keys_path=owner_keys_path,
                          expected_manifest_sha256=pack.manifest_sha256, now=now)
        return pack.manifest_sha256
    finally:
        shutil.rmtree(staging_root, ignore_errors=True)


def sign_test_hire(
    control_dir: Path,
    *,
    key_store: Any,
    owner_keys_path: Path,
    key_id: str,
    role_pack_sha256: str,
    now: int,
    employee: str = "juno",
    employee_id: str = "emp_1",
    tool_allowlist: tuple[str, ...] = ("fs_read", "skill_use"),
) -> dict:
    """Sign a minimal hire naming `role_pack_sha256` into `<control_dir>/decisions.jsonl` (+ hire.json)."""
    from decimal import Decimal

    from atlas.employees.hire import HireSpec, ModelPriceSpec, sign_and_write_hire
    from atlas.employees.signing import DecisionSigner, DecisionVerifier

    spec = HireSpec(
        employee=employee, employee_id=employee_id, role="swe", client="acme", owner="alice",
        listed_people=(1001,), monthly_budget_usd=Decimal("50.00"), model="fake/model",
        model_price_usd=ModelPriceSpec(input=Decimal("1.00"), cached_input=Decimal("0.20"), output=Decimal("2.00")),
        tool_allowlist=tool_allowlist, targets=("acme/app",), role_pack_sha256=role_pack_sha256,
        config_sha256="b" * 64, issued_at=now - 60, valid_until=now + 86400,
    )
    signer = DecisionSigner(key_store, DecisionVerifier(owner_keys_path))
    res = sign_and_write_hire(control_dir=Path(control_dir), decisions_path=Path(control_dir) / "decisions.jsonl",
                              signer=signer, key_id=key_id, spec=spec)
    return res.envelope


def employee_system_message(control_dir: Path, owner_keys_path: Path) -> dict:
    """The system message an employee's model request must start with (E7): Atlas's employee
    instructions and its installed, signed role pack."""
    from atlas.employees.role_pack import employee_static_prompt, verify_and_load_role_pack

    pack = verify_and_load_role_pack(Path(control_dir) / "role-pack", owner_keys_path=owner_keys_path)
    return {"role": "system", "content": employee_static_prompt(pack)}
