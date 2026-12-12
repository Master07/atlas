"""Test support: install a real, owner-signed role pack for hand-built employee hires (E7).

Tests that build a hire record by hand use this instead of a made-up `role_pack_sha256`, so the
pre-action gate's role-pack check runs for real in every employee test.
"""
from __future__ import annotations

import shutil
import tempfile
from pathlib import Path
from typing import Any

from atlas.employees.role_pack import default_role_pack_source, install_role_pack, stage_signed_role_pack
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
