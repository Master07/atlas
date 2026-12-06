"""TOCTOU-safe git bundle ingestion and full-history scanning for Atlas employees (A3 / §7.3)."""
from __future__ import annotations

import hashlib
import os
import posixpath
import shutil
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
    """Create ``.outbound/<task_id>.bundle`` covering ``base_sha..refs/heads/<branch>`` and return its SHA-256."""
    outbound_dir = Path(task_dir) / ".outbound"
    outbound_dir.mkdir(parents=True, exist_ok=True)
    bundle_path = outbound_dir / f"{task_id}.bundle"
    proc = subprocess.run(
        [
            "/usr/bin/git",
            "-C",
            str(task_dir),
            "bundle",
            "create",
            str(bundle_path),
            f"{base_sha}..refs/heads/{branch}",
        ],
        env={**clean_git_env(), "HOME": str(outbound_dir)},
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        close_fds=True,
        timeout=30,
    )
    if proc.returncode != 0:
        raise BundleRejectionError("bundle_create_failed", proc.stderr.strip() or "git bundle create failed")
    digest = hashlib.sha256(bundle_path.read_bytes()).hexdigest()
    return bundle_path, digest


def _open_nofollow_relative(root_dir: Path, rel_path: Path) -> int:
    """Open a regular file inside ``root_dir`` without traversing any symlink component."""
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    odir = getattr(os, "O_DIRECTORY", 0)
    if rel_path.is_absolute() or ".." in rel_path.parts or not rel_path.parts:
        raise BundleRejectionError("invalid_bundle_path", f"Bundle path escapes outbound directory: {rel_path}")
    dir_fd = os.open(root_dir, os.O_RDONLY | odir | nofollow)
    try:
        for part in rel_path.parts[:-1]:
            nxt_fd = os.open(part, os.O_RDONLY | odir | nofollow, dir_fd=dir_fd)
            os.close(dir_fd)
            dir_fd = nxt_fd
        file_fd = os.open(rel_path.parts[-1], os.O_RDONLY | nofollow, dir_fd=dir_fd)
        return file_fd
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
) -> Path:
    """Copy an untrusted bundle via ``O_NOFOLLOW`` into owner ``0700`` staging and verify SHA-256."""
    resolved_dir = Path(os.path.realpath(allowed_outbound_dir))
    raw_abs = Path(os.path.abspath(str(bundle_path)))
    try:
        rel = raw_abs.relative_to(resolved_dir)
    except ValueError:
        try:
            rel = raw_abs.relative_to(allowed_outbound_dir)
        except ValueError as exc:
            raise BundleRejectionError("invalid_bundle_path", f"Bundle outside outbound folder: {bundle_path}") from exc

    staging_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(staging_dir, 0o700)
    src_fd = _open_nofollow_relative(resolved_dir, rel)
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
                f"Expected SHA-256 {expected_sha256}, staged copy is {actual_sha}",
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
    _run_git(mirror_dir, "update-ref", "-d", temp_ref)


def inspect_and_unbundle(
    *,
    mirror_dir: Path,
    staged_bundle: Path,
    employee_name: str,
    expected_branch: str,
    base_sha: str,
    call_id: str,
    canary_values: Iterable[str] = (),
) -> BundleInspectionResult:
    """Verify refs, base ancestry, and every commit/tree/blob across ``base_sha..tip``."""
    expected_prefix = f"atlas/{employee_name}/"
    if not expected_branch.startswith(expected_prefix) or expected_branch in ("main", "master"):
        raise BundleRejectionError(
            "invalid_branch", f"Branch {expected_branch!r} must start with {expected_prefix!r}"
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
    tip_sha = refs[0][0]
    temp_ref = f"refs/atlas-staging/{call_id}"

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

    try:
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

        for commit in commits:
            # Inspect every symlink in the commit's tree for root/out-of-repo escape.
            tree_proc = _run_git(mirror_dir, "ls-tree", "-r", "-z", commit)
            if tree_proc.returncode != 0:
                raise BundleRejectionError("tree_scan_failed", tree_proc.stderr.strip())
            for raw_entry in tree_proc.stdout.split("\0"):
                if not raw_entry:
                    continue
                meta, path = raw_entry.split("\t", 1)
                mode, obj_type, oid = meta.split(None, 2)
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

            # Inspect every file touched by this commit (including intermediate commits deleted before HEAD).
            diff_proc = _run_git(mirror_dir, "diff-tree", "--root", "-r", "--no-commit-id", "-z", commit)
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
                if status != "D" and new_mode != "120000" and not set(new_oid).issubset({"0"}):
                    blob_proc = _run_git(mirror_dir, "cat-file", "-p", new_oid, text=False)
                    if blob_proc.returncode != 0:
                        raise BundleRejectionError("blob_read_failed", f"Failed to read blob for {rel_path}")
                    _check_blob_text(blob_proc.stdout, rel_path, canaries)

        staged_sha = hashlib.sha256(staged_bundle.read_bytes()).hexdigest()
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
    except BaseException:
        cleanup_temp_ref(mirror_dir, temp_ref)
        raise
