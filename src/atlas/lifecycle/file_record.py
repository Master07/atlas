"""Append-only file record for L2 offboarding (L2b).

Every file or directory created, modified, moved, or deleted by Atlas tools is recorded
in ``state/file-record.jsonl`` with:
- ``action``: ``write`` | ``mkdir`` | ``move`` | ``delete``
- ``path``: resolved path (without following a final symlink)
- ``existed_before``: whether the path already existed before Atlas touched it
- ``file_id``: ``[st_dev, st_ino]`` when available
- ``sha256``: SHA-256 checksum of regular files written by Atlas
- ``src``: prior path on ``move``

Offboarding deletes an Atlas-created file only if it is still the file Atlas created
(same ``file_id`` or same ``sha256``), never a pre-existing user file and never a file
deleted by Atlas and later recreated by the user.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path
from typing import Any

from .._filelock import exclusive_lock

FILE_RECORD_FILENAME = "file-record.jsonl"
_MAX_HASH_BYTES = 16 * 1024 * 1024  # cap hashing at 16 MiB


def file_record_path(settings) -> Path:
    return Path(settings.state_dir) / FILE_RECORD_FILENAME


def _canonical_no_follow(path: Path) -> str:
    """Resolve parent directories without following the final component if it is a symlink."""
    p = Path(os.path.expanduser(str(path)))
    parent = p.parent.resolve(strict=False)
    return str(parent / p.name)


def _stat_info(path: Path) -> tuple[list[int] | None, str]:
    """Return ``([st_dev, st_ino], sha256)`` using lstat (never follows symlinks)."""
    try:
        st = os.lstat(path)
    except OSError:
        return None, ""
    file_id = [int(st.st_dev), int(st.st_ino)]
    digest = ""
    if os.path.isfile(path) and not os.path.islink(path) and st.st_size <= _MAX_HASH_BYTES:
        h = hashlib.sha256()
        try:
            with open(path, "rb") as fh:
                for chunk in iter(lambda: fh.read(65536), b""):
                    h.update(chunk)
            digest = h.hexdigest()
        except OSError:
            digest = ""
    return file_id, digest


def _append(settings, entry: dict[str, Any]) -> None:
    if settings is None:
        return
    try:
        state_dir = Path(settings.state_dir)
        state_dir.mkdir(parents=True, exist_ok=True)
        rec = file_record_path(settings)
        with exclusive_lock(state_dir / ".file-record.lock"):
            with rec.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, sort_keys=True) + "\n")
            if os.name != "nt":
                try:
                    os.chmod(rec, 0o600)
                except OSError:
                    pass
    except OSError:
        pass


def capture_file_identity(path: Path) -> tuple[list[int] | None, str]:
    """Snapshot ``([st_dev, st_ino], sha256)`` before an overwrite or move."""
    return _stat_info(Path(os.path.expanduser(str(path))))


def record_file_write(
    settings,
    path: Path,
    *,
    existed_before: bool,
    prev_file_id: list[int] | None = None,
    prev_sha256: str = "",
) -> None:
    """Record a file written (created or modified) by an Atlas tool."""
    if settings is None:
        return
    p = Path(os.path.expanduser(str(path)))
    file_id, digest = _stat_info(p)
    entry: dict[str, Any] = {
        "ts": time.time(),
        "action": "write",
        "path": _canonical_no_follow(p),
        "existed_before": bool(existed_before),
        "file_id": file_id,
        "sha256": digest,
    }
    if prev_file_id is not None:
        entry["prev_file_id"] = prev_file_id
    if prev_sha256:
        entry["prev_sha256"] = prev_sha256
    _append(settings, entry)


def record_dir_create(settings, path: Path, *, existed_before: bool) -> None:
    """Record a directory created by an Atlas tool."""
    if settings is None:
        return
    p = Path(os.path.expanduser(str(path)))
    file_id, _ = _stat_info(p)
    _append(settings, {
        "ts": time.time(),
        "action": "mkdir",
        "path": _canonical_no_follow(p),
        "existed_before": bool(existed_before),
        "file_id": file_id,
        "sha256": "",
    })


def record_file_move(
    settings,
    src: Path,
    dst: Path,
    *,
    dst_existed_before: bool = False,
    prev_file_id: list[int] | None = None,
    prev_sha256: str = "",
    dst_prev_file_id: list[int] | None = None,
    dst_prev_sha256: str = "",
) -> None:
    """Record a move/rename so history follows the moved path."""
    if settings is None:
        return
    src_p = Path(os.path.expanduser(str(src)))
    dst_p = Path(os.path.expanduser(str(dst)))
    file_id, digest = _stat_info(dst_p)
    entry: dict[str, Any] = {
        "ts": time.time(),
        "action": "move",
        "src": _canonical_no_follow(src_p),
        "path": _canonical_no_follow(dst_p),
        "existed_before": bool(dst_existed_before),
        "file_id": file_id,
        "sha256": digest,
    }
    if prev_file_id is not None:
        entry["prev_file_id"] = prev_file_id
    if prev_sha256:
        entry["prev_sha256"] = prev_sha256
    if dst_prev_file_id is not None:
        entry["dst_prev_file_id"] = dst_prev_file_id
    if dst_prev_sha256:
        entry["dst_prev_sha256"] = dst_prev_sha256
    _append(settings, entry)


def record_file_delete(settings, path: Path) -> None:
    """Record a deletion so a later user-recreated file at the same path isn't misclassified."""
    if settings is None:
        return
    p = Path(os.path.expanduser(str(path)))
    _append(settings, {
        "ts": time.time(),
        "action": "delete",
        "path": _canonical_no_follow(p),
    })


def read_file_records(settings) -> list[dict[str, Any]]:
    p = file_record_path(settings)
    if not p.exists():
        return []
    out: list[dict[str, Any]] = []
    try:
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
                if isinstance(row, dict) and "action" in row and "path" in row:
                    out.append(row)
            except ValueError:
                continue
    except OSError:
        return []
    return out


def matches_recorded_identity(path: Path, state: dict[str, Any]) -> bool:
    """True if the file currently on disk still matches Atlas's recorded file_id or sha256."""
    cur_id, cur_hash = _stat_info(path)
    rec_id = state.get("file_id")
    rec_hash = state.get("sha256") or ""
    if rec_id is not None and cur_id is not None and cur_id == rec_id:
        return True
    if rec_hash and cur_hash and cur_hash == rec_hash:
        return True
    return False


_matches_recorded_identity = matches_recorded_identity


def classify_tracked_files(settings, *, first_started_at: float = 0.0) -> dict[str, list[str]]:
    """Classify files in workspace and allowed roots into L2 offboarding buckets.

    Buckets:
    - ``atlas_created``: created by Atlas and still the same file (safe for L2 to wipe).
    - ``changed_by_atlas``: pre-existing user files modified or moved by Atlas (kept & listed).
    - ``changed_while_atlas_worked``: untracked files modified after ``first_started_at`` (kept & listed).
    - ``not_atlas``: other pre-existing untracked files (kept & listed).
    """
    records = read_file_records(settings)
    # Track per-path provenance state: {origin: "atlas"|"user", file_id, sha256, deleted}
    tracked: dict[str, dict[str, Any]] = {}

    def _prev_matches_recorded(
        prev_state: dict[str, Any],
        row: dict[str, Any],
        *,
        id_key: str = "prev_file_id",
        sha_key: str = "prev_sha256",
    ) -> bool:
        """True if pre-operation identity matches previously recorded Atlas file (or wasn't captured)."""
        p_id = row.get(id_key)
        p_sha = row.get(sha_key) or ""
        if p_id is None and not p_sha:
            return True
        r_id = prev_state.get("file_id")
        r_sha = prev_state.get("sha256") or ""
        if r_id is not None and p_id is not None and r_id == p_id:
            return True
        if r_sha and p_sha and r_sha == p_sha:
            return True
        return False

    for row in records:
        action = row.get("action")
        path = str(row.get("path", ""))
        if not path:
            continue
        if action in ("write", "mkdir"):
            prev = tracked.get(path)
            if prev is not None and not prev.get("deleted"):
                # Only inherit "atlas" ownership if the file was still Atlas's before overwrite.
                if prev["origin"] == "atlas" and _prev_matches_recorded(prev, row):
                    origin = "atlas"
                else:
                    origin = "user"
            else:
                origin = "user" if row.get("existed_before") else "atlas"
            tracked[path] = {
                "origin": origin,
                "file_id": row.get("file_id"),
                "sha256": row.get("sha256", ""),
                "deleted": False,
                "is_dir": action == "mkdir",
            }
        elif action == "move":
            src = str(row.get("src", ""))
            prev_src = tracked.pop(src, None)
            prev_dst = tracked.get(path)
            if prev_src is not None and not prev_src.get("deleted"):
                if prev_src["origin"] == "atlas" and _prev_matches_recorded(prev_src, row):
                    origin = "atlas"
                else:
                    origin = "user"
            else:
                # Moving an untracked file means it existed before Atlas moved it -> user's file.
                origin = "user"
            # Preserve the user's destination: overwriting an existing user file (tracked, untracked,
            # or an Atlas-created destination that the user replaced before the move) makes the
            # destination `changed_by_atlas` (origin="user"), never `atlas_created`.
            if row.get("existed_before"):
                dst_still_atlas = (
                    prev_dst is not None
                    and not prev_dst.get("deleted")
                    and prev_dst["origin"] == "atlas"
                    and _prev_matches_recorded(
                        prev_dst, row, id_key="dst_prev_file_id", sha_key="dst_prev_sha256"
                    )
                )
                if not dst_still_atlas:
                    origin = "user"
            elif prev_dst is not None and not prev_dst.get("deleted") and prev_dst["origin"] == "user":
                origin = "user"
            is_dir_move = bool(prev_src.get("is_dir", False)) if prev_src else (Path(path).is_dir() and not os.path.islink(path))
            tracked[path] = {
                "origin": origin,
                "file_id": row.get("file_id"),
                "sha256": row.get("sha256", ""),
                "deleted": False,
                "is_dir": is_dir_move,
            }
            # Rebase tracked descendants when a directory is moved/renamed.
            if src:
                src_prefix = src.rstrip(os.sep) + os.sep
                descendants = [k for k in list(tracked.keys()) if k.startswith(src_prefix)]
                for old_desc in descendants:
                    rel = old_desc[len(src_prefix):]
                    new_desc = path.rstrip(os.sep) + os.sep + rel
                    tracked[new_desc] = tracked.pop(old_desc)
        elif action == "delete":
            prev = tracked.get(path)
            if prev is not None:
                prev["deleted"] = True
            else:
                tracked[path] = {"origin": "user", "file_id": None, "sha256": "", "deleted": True}

    atlas_created: list[str] = []
    atlas_created_dirs: list[str] = []
    atlas_created_identities: dict[str, dict[str, Any]] = {}
    changed_by_atlas: list[str] = []
    changed_while: list[str] = []
    not_atlas: list[str] = []
    seen_paths: set[str] = set()

    for p_str, info in sorted(tracked.items()):
        p = Path(p_str)
        if not os.path.lexists(p):
            continue
        if info.get("deleted"):
            # Deleted by Atlas, then something exists now -> recreated by user!
            continue
        if info["origin"] == "atlas":
            if info.get("is_dir") or (p.is_dir() and not os.path.islink(p)):
                # Keep directories separate so wipe removes them only when empty (never nuking user children).
                atlas_created_dirs.append(p_str)
                seen_paths.add(p_str)
            elif matches_recorded_identity(p, info):
                atlas_created.append(p_str)
                atlas_created_identities[p_str] = {
                    "file_id": info.get("file_id"),
                    "sha256": info.get("sha256", ""),
                }
                seen_paths.add(p_str)
            else:
                # Replaced with a different file since Atlas wrote it -> treat as user's.
                changed_by_atlas.append(p_str)
                seen_paths.add(p_str)
        else:
            changed_by_atlas.append(p_str)
            seen_paths.add(p_str)

    # Walk workspace & allowed roots (without following symlinks) for untracked files.
    skip_dirs = {
        str(Path(settings.state_dir).resolve(strict=False)),
        str(Path(settings.records_root).resolve(strict=False)),
        str((Path(settings.workspace) / "skills").resolve(strict=False)),
        str((Path(settings.workspace) / "tasks").resolve(strict=False)),
        str((Path(settings.workspace) / "memory").resolve(strict=False)),
    }
    atlas_control_files = {
        "IDENTITY.md", "SOUL.md", "USER.md", "MEMORY.md",
        "MEMORY.proposed.md", "HEARTBEAT.md", "scope.txt",
    }

    skip_dir_names = {".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache", ".mypy_cache"}
    roots_to_walk = [settings.workspace, *settings.policy.allow_roots]
    walked_roots: list[Path] = []
    for root in roots_to_walk:
        root_p = Path(root).resolve(strict=False)
        if root_p not in walked_roots and root_p.is_dir():
            walked_roots.append(root_p)

    for root_p in walked_roots:
        for dirpath, dirnames, filenames in os.walk(root_p, followlinks=False):
            dp = str(Path(dirpath).resolve(strict=False))
            # Prune Atlas-owned control dirs and build/cache trees
            dirnames[:] = [
                d for d in dirnames
                if d not in skip_dir_names and str((Path(dirpath) / d).resolve(strict=False)) not in skip_dirs
            ]
            for fn in filenames:
                fp = Path(dirpath) / fn
                if dp == str(Path(settings.workspace).resolve(strict=False)) and fn in atlas_control_files:
                    continue
                canon = _canonical_no_follow(fp)
                if canon in seen_paths:
                    continue
                seen_paths.add(canon)
                try:
                    st = os.lstat(fp)
                    if first_started_at > 0 and st.st_mtime > first_started_at:
                        changed_while.append(canon)
                    else:
                        not_atlas.append(canon)
                except OSError:
                    not_atlas.append(canon)

    return {
        "atlas_created": sorted(atlas_created),
        "atlas_created_dirs": sorted(atlas_created_dirs),
        "atlas_created_identities": atlas_created_identities,
        "changed_by_atlas": sorted(changed_by_atlas),
        "changed_while_atlas_worked": sorted(changed_while),
        "not_atlas": sorted(not_atlas),
    }
