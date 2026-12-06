"""TOCTOU-safe git bundle ingestion and full-history scanning for Atlas employees (A3 / §7.3)."""
from __future__ import annotations

import hashlib
import os
import posixpath
import re
import stat
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from ..providers.errors import mask_everything

_FORBIDDEN_TREE_NAMES = {".gitmodules", ".git"}
_FLAGGED_BASENAMES = frozenset(
    {
        "pyproject.toml",
        "setup.py",
        "setup.cfg",
        "requirements.txt",
        "package.json",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "makefile",
        "dockerfile",
        "conftest.py",
    }
)


class BundleRejectionError(RuntimeError):
    """Raised when an employee outbound git bundle violates containment or safety policy."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}")


@dataclass(frozen=True)
class BundleInspectionResult:
    """Verified metadata returned after staging and inspecting an outbound bundle."""

    staged_bundle: Path
    sha256: str
    branch: str
    temp_ref: str
    base_sha: str
    tip_sha: str
    commit_count: int
    flagged_files: tuple[str, ...] = ()


def clean_git_env() -> dict[str, str]:
    """Stripped environment blocking proxy overrides and external/user git configs."""
    return {
        "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
        "LANG": "en_US.UTF-8",
        "LC_ALL": "en_US.UTF-8",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ASKPASS": "/usr/bin/false",
    }


def hardened_git_argv(repo_dir: Path | str, *args: str) -> list[str]:
    """Owner-side hardened git command overriding untrusted repository config hooks."""
    return [
        "/usr/bin/git",
        "-C",
        str(repo_dir),
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.sshCommand=/usr/bin/false",
        "-c",
        "credential.helper=",
        "-c",
        "http.proxy=",
        "-c",
        "https.proxy=",
        "-c",
        "protocol.allow=never",
        "-c",
        "protocol.https.allow=always",
        *args,
    ]


def _run_git(repo_dir: Path, *args: str, text: bool = True) -> subprocess.CompletedProcess:
    kwargs: dict[str, object] = {
        "env": clean_git_env(),
        "capture_output": True,
        "close_fds": True,
        "timeout": 30,
    }
    if text:
        kwargs.update(text=True, encoding="utf-8", errors="replace")
    return subprocess.run(hardened_git_argv(repo_dir, *args), **kwargs)


def create_outbound_bundle(
    task_dir: Path,
    *,
    task_id: str,
    base_sha: str,
    branch: str,
) -> tuple[Path, str]:
    """Create ``.outbound/<task_id>.bundle`` inside an employee repo (sandbox-side helper only).

    Validates single-segment ``task_id``, SHA format, branch name, and non-symlink ``.git`` /
    ``.outbound`` directories; must never be invoked unsandboxed by owner code on untrusted repos.
    """
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", task_id):
        raise BundleRejectionError("invalid_task_id", f"Invalid task_id: {task_id!r}")
    if not re.fullmatch(r"[0-9a-fA-F]{7,64}", base_sha):
        raise BundleRejectionError("invalid_base_sha", f"Invalid base SHA format: {base_sha!r}")
    if (
        not branch
        or branch.startswith(("-", "/", "."))
        or branch.endswith((".", "/"))
        or branch.endswith(".lock")
        or ".." in branch
        or "//" in branch
        or "@{" in branch
        or any(ord(c) <= 0x20 or c in ":~^?*[]\\" for c in branch)
    ):
        raise BundleRejectionError("invalid_branch", f"Invalid branch name: {branch!r}")

    task_path = Path(task_dir)
    dotgit = task_path / ".git"
    if dotgit.is_symlink() or not dotgit.is_dir():
        raise BundleRejectionError("invalid_git_dir", f"Task repo .git must be a real directory: {dotgit}")

    outbound_dir = task_path / ".outbound"
    if outbound_dir.is_symlink():
        raise BundleRejectionError(
            "symlink_or_access_denied", f"Outbound directory cannot be a symlink: {outbound_dir}"
        )
    outbound_dir.mkdir(parents=True, exist_ok=True)
    bundle_path = outbound_dir / f"{task_id}.bundle"
    try:
        st_existing = os.lstat(bundle_path)
    except FileNotFoundError:
        st_existing = None
    if st_existing is not None:
        if stat.S_ISLNK(st_existing.st_mode) or not stat.S_ISREG(st_existing.st_mode):
            raise BundleRejectionError(
                "symlink_or_access_denied", f"Outbound bundle target cannot be a symlink or special file: {bundle_path}"
            )
    env = {**clean_git_env(), "HOME": str(outbound_dir), "GIT_DISCOVERY_ACROSS_FILESYSTEM": "0"}
    proc = subprocess.run(
        hardened_git_argv(
            task_path,
            f"--git-dir={dotgit}",
            f"--work-tree={task_path}",
            "-c",
            "alias.bundle=",
            "-c",
            "uploadpack.packObjectsHook=false",
            "bundle",
            "create",
            "--",
            str(bundle_path),
            f"{base_sha}..refs/heads/{branch}",
        ),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        close_fds=True,
        timeout=30,
    )
    if proc.returncode != 0:
        raise BundleRejectionError("bundle_create_failed", proc.stderr.strip() or "git bundle create failed")
    fd = _open_nofollow_relative(Path(os.path.realpath(task_path)), Path(".outbound") / f"{task_id}.bundle")
    hasher = hashlib.sha256()
    with os.fdopen(fd, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            hasher.update(chunk)
    return bundle_path, hasher.hexdigest()


def _open_nofollow_relative(root_dir: Path, rel_path: Path) -> int:
    """Open a regular file inside ``root_dir`` without traversing any symlink or FIFO."""
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        raise BundleRejectionError("unsupported_platform", "OS lacks O_NOFOLLOW/O_DIRECTORY support")
    nofollow = os.O_NOFOLLOW
    odir = os.O_DIRECTORY
    nonblock = getattr(os, "O_NONBLOCK", 0)
    if rel_path.is_absolute() or ".." in rel_path.parts or not rel_path.parts:
        raise BundleRejectionError("invalid_bundle_path", f"Bundle path escapes outbound directory: {rel_path}")
    try:
        dir_fd = os.open(root_dir, os.O_RDONLY | odir | nofollow)
    except OSError as exc:
        raise BundleRejectionError("symlink_or_access_denied", f"Cannot open outbound root safely: {exc}") from exc
    try:
        for part in rel_path.parts[:-1]:
            nxt_fd = os.open(part, os.O_RDONLY | odir | nofollow, dir_fd=dir_fd)
            os.close(dir_fd)
            dir_fd = nxt_fd
        file_fd = os.open(rel_path.parts[-1], os.O_RDONLY | nofollow | nonblock, dir_fd=dir_fd)
        try:
            st = os.fstat(file_fd)
        except OSError as exc:
            os.close(file_fd)
            raise BundleRejectionError("symlink_or_access_denied", f"Cannot stat bundle file: {exc}") from exc
        if not stat.S_ISREG(st.st_mode):
            os.close(file_fd)
            raise BundleRejectionError("not_regular_file", f"Bundle path is not a regular file: {rel_path}")
        return file_fd
    except BundleRejectionError:
        raise
    except OSError as exc:
        raise BundleRejectionError("symlink_or_access_denied", f"Cannot open bundle safely: {exc}") from exc
    finally:
        try:
            os.close(dir_fd)
        except OSError:
            pass


def stage_and_verify_bundle(
    *,
    bundle_path: Path,
    allowed_outbound_dir: Path,
    staging_dir: Path,
    call_id: str,
    expected_sha256: str,
    task_root: Path | None = None,
) -> Path:
    """Copy an untrusted bundle via ``O_NOFOLLOW`` into owner ``0700`` staging and verify SHA-256."""
    if os.path.islink(allowed_outbound_dir):
        raise BundleRejectionError(
            "symlink_or_access_denied", f"Outbound directory cannot be a symlink: {allowed_outbound_dir}"
        )
    raw_abs = Path(os.path.abspath(str(bundle_path)))
    raw_outbound = Path(os.path.abspath(str(allowed_outbound_dir)))
    if task_root is not None:
        if task_root.is_symlink() or task_root.parent.is_symlink():
            raise BundleRejectionError(
                "symlink_or_access_denied",
                f"Task directory or parent cannot be a symlink: {task_root}",
            )
        raw_task = Path(os.path.abspath(str(task_root)))
        anchor = Path(os.path.realpath(task_root))
        out_rel: Path | None = None
        for cand_task in (raw_task, anchor):
            try:
                out_rel = raw_outbound.relative_to(cand_task)
                break
            except ValueError:
                continue
        if out_rel is None:
            raise BundleRejectionError(
                "invalid_bundle_path", f"Outbound directory outside task root: {allowed_outbound_dir}"
            )
        rel_in_out: Path | None = None
        for cand_out in (raw_outbound, anchor / out_rel):
            try:
                rel_in_out = raw_abs.relative_to(cand_out)
                break
            except ValueError:
                continue
        if rel_in_out is None:
            raise BundleRejectionError("invalid_bundle_path", f"Bundle outside outbound folder: {bundle_path}")
        open_root = anchor
        open_rel = out_rel / rel_in_out
    else:
        anchor_parent = Path(os.path.realpath(allowed_outbound_dir.parent))
        rel_in_out = None
        for cand_out in (raw_outbound, anchor_parent / allowed_outbound_dir.name):
            try:
                rel_in_out = raw_abs.relative_to(cand_out)
                break
            except ValueError:
                continue
        if rel_in_out is None:
            raise BundleRejectionError("invalid_bundle_path", f"Bundle outside outbound folder: {bundle_path}")
        open_root = anchor_parent
        open_rel = Path(allowed_outbound_dir.name) / rel_in_out

    staging_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(staging_dir, 0o700)
    src_fd = _open_nofollow_relative(open_root, open_rel)
    hasher = hashlib.sha256()
    tmp_fd, tmp_name = tempfile.mkstemp(prefix=f".{call_id}.", suffix=".bundle.tmp", dir=staging_dir)
    staged_dest = staging_dir / f"{call_id}.bundle"
    try:
        with os.fdopen(src_fd, "rb") as src, os.fdopen(tmp_fd, "wb") as dst:
            while True:
                chunk = src.read(65536)
                if not chunk:
                    break
                hasher.update(chunk)
                dst.write(chunk)
            dst.flush()
            os.fsync(dst.fileno())
        os.chmod(tmp_name, 0o600)
        actual_sha = hasher.hexdigest()
        if actual_sha.lower() != expected_sha256.strip().lower():
            raise BundleRejectionError(
                "bundle_sha256_mismatch",
                "Staged bundle SHA-256 did not match expected digest",
            )
        os.replace(tmp_name, staged_dest)
        return staged_dest
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _check_path_forbidden(rel_path: str, *, flagged: set[str]) -> None:
    norm = posixpath.normpath(rel_path)
    parts = norm.split("/")
    low_parts = [p.lower() for p in parts]
    if any(p in _FORBIDDEN_TREE_NAMES for p in low_parts):
        raise BundleRejectionError("forbidden_path", f"Bundle touches forbidden git path: {rel_path}")
    for i in range(len(low_parts) - 1):
        if low_parts[i] == ".github" and low_parts[i + 1] == "workflows":
            raise BundleRejectionError("forbidden_path", f"Bundle modifies workflow file: {rel_path}")
    if ".github" in low_parts or low_parts[-1] in _FLAGGED_BASENAMES:
        flagged.add(rel_path)


def _check_blob_text(data: bytes, path: str, canary_values: Iterable[str]) -> None:
    if len(data) > 16 * 1024 * 1024:
        raise BundleRejectionError(
            "blob_too_large", f"Blob exceeds 16 MiB secret-scan limit in {path}"
        )
    canaries = [c for c in canary_values if c]
    raw_views = [
        data.decode("utf-8", errors="replace"),
        data.replace(b"\x00", b"").decode("utf-8", errors="replace"),
    ]
    for enc in ("utf-16-le", "utf-16-be"):
        raw_views.append(data.decode(enc, errors="replace").replace("\x00", ""))
        for canary in canaries:
            if canary.encode(enc) in data:
                raise BundleRejectionError(
                    "canary_detected", f"Canary string detected in committed file history: {path}"
                )
    for text in raw_views:
        if mask_everything(text) != text:
            raise BundleRejectionError(
                "secret_detected", f"Potential secret detected in committed file history: {path}"
            )
        for canary in canaries:
            if canary in text:
                raise BundleRejectionError(
                    "canary_detected", f"Canary string detected in committed file history: {path}"
                )


def cleanup_temp_ref(mirror_dir: Path, temp_ref: str) -> None:
    """Remove an isolated staging ref from the owner mirror."""
    proc = _run_git(mirror_dir, "update-ref", "-d", temp_ref)
    if proc.returncode != 0:
        raise BundleRejectionError(
            "cleanup_failed", proc.stderr.strip() or f"Failed deleting staging ref {temp_ref}"
        )


def inspect_and_unbundle(
    *,
    mirror_dir: Path,
    staged_bundle: Path,
    employee_name: str,
    expected_branch: str,
    base_sha: str,
    call_id: str,
    canary_values: Iterable[str] = (),
    expected_base_ref: str = "HEAD",
) -> BundleInspectionResult:
    """Verify refs, pinned base tip, and every commit/tree/blob across ``base_sha..tip``."""
    expected_prefix = f"atlas/{employee_name}/"
    if not expected_branch.startswith(expected_prefix) or expected_branch in ("main", "master"):
        raise BundleRejectionError(
            "invalid_branch", f"Branch {expected_branch!r} must start with {expected_prefix!r}"
        )
    if not re.fullmatch(r"[0-9a-fA-F]{7,64}", base_sha):
        raise BundleRejectionError("invalid_base_sha", f"Invalid base SHA format: {base_sha!r}")
    tip_proc = _run_git(mirror_dir, "rev-parse", "--verify", f"{expected_base_ref}^{{commit}}")
    if tip_proc.returncode != 0:
        raise BundleRejectionError(
            "invalid_base_ref", tip_proc.stderr.strip() or f"Cannot resolve {expected_base_ref}"
        )
    mirror_tip = tip_proc.stdout.strip().lower()
    if base_sha.lower() != mirror_tip:
        raise BundleRejectionError(
            "base_sha_mismatch",
            f"Bundle base {base_sha} does not match mirror tip {mirror_tip}",
        )

    heads_proc = _run_git(mirror_dir, "bundle", "list-heads", str(staged_bundle))
    if heads_proc.returncode != 0:
        raise BundleRejectionError("invalid_bundle", heads_proc.stderr.strip() or "git bundle list-heads failed")

    refs: list[tuple[str, str]] = []
    for line in heads_proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        sha, ref = line.split(None, 1)
        refs.append((sha, ref))

    expected_ref = f"refs/heads/{expected_branch}"
    if len(refs) != 1 or refs[0][1] != expected_ref:
        raise BundleRejectionError(
            "unexpected_refs",
            f"Bundle must carry only {expected_ref}, got {[r[1] for r in refs]}",
        )
    verify_proc = _run_git(mirror_dir, "bundle", "verify", str(staged_bundle))
    if verify_proc.returncode != 0:
        raise BundleRejectionError("invalid_bundle", verify_proc.stderr.strip() or "git bundle verify failed")
    tip_sha = refs[0][0]
    temp_ref = f"refs/atlas-staging/{call_id}"

    try:
        # Unbundle only the already-verified staged regular file into an isolated temp ref.
        fetch_proc = _run_git(
            mirror_dir,
            "-c",
            "protocol.file.allow=always",
            "fetch",
            "--no-tags",
            str(staged_bundle),
            f"{expected_ref}:{temp_ref}",
        )
        if fetch_proc.returncode != 0:
            raise BundleRejectionError("unbundle_failed", fetch_proc.stderr.strip() or "git fetch bundle failed")
        anc = _run_git(mirror_dir, "merge-base", "--is-ancestor", base_sha, temp_ref)
        if anc.returncode != 0:
            raise BundleRejectionError(
                "non_fast_forward",
                f"Base commit {base_sha} is not an ancestor of bundle tip {tip_sha}",
            )

        revs_proc = _run_git(mirror_dir, "rev-list", "--reverse", f"{base_sha}..{temp_ref}")
        if revs_proc.returncode != 0:
            raise BundleRejectionError("rev_list_failed", revs_proc.stderr.strip())
        commits = [c.strip() for c in revs_proc.stdout.splitlines() if c.strip()]
        if not commits:
            raise BundleRejectionError("empty_bundle", f"No commits between {base_sha} and {tip_sha}")

        flagged: set[str] = set()
        canaries = tuple(canary_values)
        scanned_blobs: set[str] = set()

        for commit in commits:
            msg_proc = _run_git(mirror_dir, "show", "-s", "--format=%B", commit, text=False)
            if msg_proc.returncode != 0:
                raise BundleRejectionError("commit_read_failed", f"Failed to read commit message for {commit}")
            _check_blob_text(msg_proc.stdout, f"commit:{commit[:12]}", canaries)

            # Inspect every symlink / gitlink in the commit's tree.
            tree_proc = _run_git(mirror_dir, "ls-tree", "-r", "-z", commit)
            if tree_proc.returncode != 0:
                raise BundleRejectionError("tree_scan_failed", tree_proc.stderr.strip())
            for raw_entry in tree_proc.stdout.split("\0"):
                if not raw_entry:
                    continue
                meta, path = raw_entry.split("\t", 1)
                mode, obj_type, oid = meta.split(None, 2)
                if mode == "160000":
                    raise BundleRejectionError("forbidden_submodule", f"Submodule gitlink forbidden: {path}")
                if mode == "120000" and obj_type == "blob":
                    target_proc = _run_git(mirror_dir, "cat-file", "-p", oid, text=False)
                    if target_proc.returncode != 0:
                        raise BundleRejectionError("blob_read_failed", f"Failed to read symlink {path}")
                    target = target_proc.stdout.decode("utf-8", errors="replace").strip()
                    if target.startswith("/"):
                        raise BundleRejectionError("symlink_escape", f"Absolute symlink forbidden: {path} -> {target}")
                    parent = posixpath.dirname(path)
                    joined = posixpath.normpath(posixpath.join(parent, target) if parent else target)
                    if joined == ".." or joined.startswith("../"):
                        raise BundleRejectionError("symlink_escape", f"Repo-escaping symlink forbidden: {path} -> {target}")
                    joined_parts = [p.lower() for p in joined.split("/") if p and p != "."]
                    if any(p in _FORBIDDEN_TREE_NAMES for p in joined_parts):
                        raise BundleRejectionError(
                            "symlink_forbidden_target",
                            f"Symlink targets forbidden git path: {path} -> {target}",
                        )

            # Inspect every file touched by this commit (including merge commits via -m and deleted commits).
            diff_proc = _run_git(mirror_dir, "diff-tree", "-m", "--root", "-r", "--no-commit-id", "-z", commit)
            if diff_proc.returncode != 0:
                raise BundleRejectionError("diff_scan_failed", diff_proc.stderr.strip())
            parts = diff_proc.stdout.split("\0")
            i = 0
            while i < len(parts):
                entry = parts[i]
                i += 1
                if not entry or not entry.startswith(":"):
                    continue
                meta_fields = entry[1:].split()
                new_mode = meta_fields[1]
                new_oid = meta_fields[3]
                status = meta_fields[4]
                if status.startswith(("R", "C")):
                    old_path = parts[i]
                    new_path = parts[i + 1]
                    i += 2
                    _check_path_forbidden(old_path, flagged=flagged)
                    rel_path = new_path
                else:
                    rel_path = parts[i]
                    i += 1
                _check_path_forbidden(rel_path, flagged=flagged)
                if new_mode == "160000":
                    raise BundleRejectionError("forbidden_submodule", f"Submodule gitlink forbidden: {rel_path}")
                if status != "D" and new_mode != "120000" and not set(new_oid).issubset({"0"}):
                    if new_oid not in scanned_blobs:
                        blob_proc = _run_git(mirror_dir, "cat-file", "-p", new_oid, text=False)
                        if blob_proc.returncode != 0:
                            raise BundleRejectionError("blob_read_failed", f"Failed to read blob for {rel_path}")
                        _check_blob_text(blob_proc.stdout, rel_path, canaries)
                        scanned_blobs.add(new_oid)

        # Defense-in-depth: also inspect every newly introduced blob across base_sha..temp_ref.
        obj_proc = _run_git(mirror_dir, "rev-list", "--objects", f"{base_sha}..{temp_ref}")
        if obj_proc.returncode != 0:
            raise BundleRejectionError("object_scan_failed", obj_proc.stderr.strip())
        for obj_line in obj_proc.stdout.splitlines():
            obj_line = obj_line.strip()
            if not obj_line:
                continue
            parts_obj = obj_line.split(None, 1)
            oid = parts_obj[0]
            obj_path = parts_obj[1] if len(parts_obj) > 1 else ""
            if not obj_path or oid in scanned_blobs:
                continue
            type_proc = _run_git(mirror_dir, "cat-file", "-t", oid)
            if type_proc.returncode != 0:
                raise BundleRejectionError("object_read_failed", f"Failed to inspect object {oid}")
            if type_proc.stdout.strip() == "blob":
                _check_path_forbidden(obj_path, flagged=flagged)
                blob_proc = _run_git(mirror_dir, "cat-file", "-p", oid, text=False)
                if blob_proc.returncode != 0:
                    raise BundleRejectionError("blob_read_failed", f"Failed to read blob for {obj_path}")
                _check_blob_text(blob_proc.stdout, obj_path, canaries)
                scanned_blobs.add(oid)

        sfd = os.open(staged_bundle, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        hasher = hashlib.sha256()
        with os.fdopen(sfd, "rb") as sfh:
            while True:
                chunk = sfh.read(65536)
                if not chunk:
                    break
                hasher.update(chunk)
        staged_sha = hasher.hexdigest()
        return BundleInspectionResult(
            staged_bundle=staged_bundle,
            sha256=staged_sha,
            branch=expected_branch,
            temp_ref=temp_ref,
            base_sha=base_sha,
            tip_sha=tip_sha,
            commit_count=len(commits),
            flagged_files=tuple(sorted(flagged)),
        )
    except BaseException as orig_exc:
        cleanup_errs: list[str] = []
        try:
            del_proc = _run_git(mirror_dir, "update-ref", "-d", temp_ref)
            if del_proc.returncode != 0:
                cleanup_errs.append(f"update-ref -d failed: {del_proc.stderr.strip() or del_proc.returncode}")
        except Exception as exc:  # noqa: BLE001
            cleanup_errs.append(f"update-ref -d error: {exc}")
        try:
            prune_proc = _run_git(mirror_dir, "prune", "--expire=now")
            if prune_proc.returncode != 0:
                cleanup_errs.append(f"git prune failed: {prune_proc.stderr.strip() or prune_proc.returncode}")
        except Exception as exc:  # noqa: BLE001
            cleanup_errs.append(f"git prune error: {exc}")
        if cleanup_errs:
            detail = "; ".join(cleanup_errs)
            if isinstance(orig_exc, BundleRejectionError):
                raise BundleRejectionError(orig_exc.code, f"{orig_exc} [mirror cleanup failed: {detail}]") from orig_exc
            raise BundleRejectionError("cleanup_failed", f"{orig_exc} [mirror cleanup failed: {detail}]") from orig_exc
        raise
