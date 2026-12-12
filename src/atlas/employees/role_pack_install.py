"""Signing a copy of a role pack and installing it in an employee's control folder (E7).

One job: move pack files from the owner's source folder to an employee, signed and read-only.
Reading and checking are in `role_pack_tree.py`; verifying and loading in `role_pack.py`.

What this module must never do: install a pack it hasn't verified as the one the hire names, leave
a half-written pack where the employee reads it, follow a link while copying, or write a pack the
employee's group could change.
"""
from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path
from typing import Any

from .role_pack import (
    PACK_ID,
    PACK_MANIFEST,
    PACK_SIG,
    VerifiedRolePack,
    sign_role_pack,
    verify_and_load_role_pack,
)
from .role_pack_tree import MOUNTED_DIR_MODE, MOUNTED_FILE_MODE, RolePackError, check_dirs, read_pack_tree

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


def _write_new(target: Path, data: bytes, mode: int, *, fsync: bool) -> None:
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW, mode)
    try:
        os.fchmod(fd, mode)
        os.write(fd, data)
        if fsync:
            os.fsync(fd)
    finally:
        os.close(fd)


def _fsync_dir(path: Path) -> None:
    """Flush a folder's entries to disk, so a rename into it survives a power cut."""
    if os.name == "nt":  # Windows can't open a folder this way; its renames are journalled
        return
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def install_role_pack(
    source: Path,
    dest: Path,
    *,
    owner_keys_path: Path,
    expected_manifest_sha256: str,
    expected_owner_uid: int | None = None,
    group_gid: int | None = None,
    now: int | None = None,
) -> VerifiedRolePack:
    """Copy a signed pack into an employee's control folder, read-only, and verify the copy.

    The source is verified first and must be the pack the hire record names. Files go to a fresh
    staging folder next to `dest`: folders `0750`, files `0640`, every entry set to `group_gid`
    (default: the group of the folder holding `dest`, the employee's control group), so the
    employee can read but never write. The staged copy is verified as an installed pack, and only
    then replaces `dest`. Nothing half-written is ever at `dest`.
    """
    verify_and_load_role_pack(source, owner_keys_path=owner_keys_path, expected_owner_uid=expected_owner_uid,
                              expected_manifest_sha256=expected_manifest_sha256, now=now)
    raw = read_pack_tree(source, expected_owner_uid=expected_owner_uid)
    dest = Path(dest)
    if not dest.parent.exists():
        dest.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(dest.parent, 0o750)  # as provisioning makes it: owner, control group, nobody else
    gid = int(group_gid) if group_gid is not None else os.stat(dest.parent, follow_symlinks=False).st_gid
    staging = Path(tempfile.mkdtemp(prefix=".role-pack-staging-", dir=dest.parent))
    try:
        os.chmod(staging, MOUNTED_DIR_MODE)
        for rel in sorted(raw):
            target = staging.joinpath(*rel.split("/"))
            target.parent.mkdir(mode=MOUNTED_DIR_MODE, parents=True, exist_ok=True)
            _write_new(target, raw[rel], MOUNTED_FILE_MODE, fsync=True)
        for path in [staging, *staging.rglob("*")]:
            if path.is_dir():
                os.chmod(path, MOUNTED_DIR_MODE)
            os.chown(path, -1, gid, follow_symlinks=False)
        installed = verify_and_load_role_pack(staging, owner_keys_path=owner_keys_path,
                                              expected_owner_uid=expected_owner_uid,
                                              expected_manifest_sha256=expected_manifest_sha256,
                                              now=now, mounted=True, expected_gid=gid)
        if dest.is_symlink():
            raise RolePackError(f"{dest} is a link; refusing to replace it")
        for folder in sorted((p for p in [staging, *staging.rglob("*")] if p.is_dir()), reverse=True):
            _fsync_dir(folder)
        if dest.exists():
            old = dest.with_name(f".{dest.name}.old-{os.getpid()}")
            os.replace(dest, old)
            os.replace(staging, dest)
            _fsync_dir(dest.parent)
            shutil.rmtree(old, ignore_errors=True)
        else:
            os.replace(staging, dest)
        _fsync_dir(dest.parent)
        import dataclasses

        return dataclasses.replace(installed, root=dest)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise


def stage_signed_role_pack(
    source: Path,
    staging_dir: Path,
    *,
    pack_id: str,
    version: str,
    role: str,
    tools: list[str],
    key_store: Any,
    owner_keys_path: Path,
    key_id: str,
    now: int | None = None,
) -> VerifiedRolePack:
    """Copy a pack's source files (never following links) into an empty folder and sign the copy there.

    Any `pack.toml`/`pack.sig` in the source is ignored: the owner's signature is always made fresh
    over exactly the files being installed.
    """
    dirs: set[str] = set()
    raw = read_pack_tree(source, dirs=dirs)
    check_dirs(dirs, set(raw))  # an empty or unexpected source folder is refused, as signing in place does
    raw.pop(PACK_MANIFEST, None)
    raw.pop(PACK_SIG, None)
    staging_dir = Path(staging_dir)
    if any(staging_dir.iterdir()):
        raise RolePackError(f"{staging_dir} must be empty")
    for rel in sorted(raw):
        target = staging_dir.joinpath(*rel.split("/"))
        target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        _write_new(target, raw[rel], 0o644, fsync=False)
    sign_role_pack(staging_dir, pack_id=pack_id, version=version, role=role, tools=tools,
                   key_store=key_store, owner_keys_path=owner_keys_path, key_id=key_id, now=now)
    return verify_and_load_role_pack(staging_dir, owner_keys_path=owner_keys_path, now=now)


def diff_role_packs(old: Path, new: Path) -> dict[str, list[str]]:
    """Which files a new version of a pack adds, removes or changes (for the owner to review before signing)."""
    old_raw = {k: v for k, v in read_pack_tree(old).items() if k not in (PACK_MANIFEST, PACK_SIG)}
    new_raw = {k: v for k, v in read_pack_tree(new).items() if k not in (PACK_MANIFEST, PACK_SIG)}
    return {
        "added": sorted(set(new_raw) - set(old_raw)),
        "removed": sorted(set(old_raw) - set(new_raw)),
        "changed": sorted(k for k in set(old_raw) & set(new_raw) if old_raw[k] != new_raw[k]),
    }


def default_role_pack_source(pack_id: str) -> Path:
    """`role-packs/<pack_id>` in the Atlas checkout this code runs from."""
    if not PACK_ID.fullmatch(pack_id):
        raise RolePackError(f"invalid role pack id {pack_id!r}")
    return Path(__file__).resolve().parents[3] / "role-packs" / pack_id
