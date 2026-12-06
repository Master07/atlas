"""Fail-closed E5 connector scope checks against signed employee hire records."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable

from .hire import HireSpec

PROTECTED_BRANCH_NAMES = frozenset({"main", "master", "head"})
_VALID_REPO_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
_BAD_REF_CHARS_RE = re.compile(r"[\s\x00-\x1f\x7f~^:?*\[\\]")


class ScopeDeniedError(RuntimeError):
    """Raised when a connector action violates the signed employee hire scope."""

    def __init__(self, code: str, detail: str, *, target: str = "") -> None:
        self.code = code
        self.detail = detail
        self.target = target
        super().__init__(f"{code}: {detail}")


@dataclass(frozen=True)
class ScopeCheckResult:
    """Outcome of a single fail-closed connector scope validation."""

    allowed: bool
    code: str
    detail: str
    target: str = ""


def _normalize_repo(raw: str | None) -> str | None:
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    if not cleaned or cleaned != raw or "://" in cleaned or "*" in cleaned:
        return None
    if not _VALID_REPO_RE.fullmatch(cleaned):
        return None
    owner, repo = cleaned.split("/", 1)
    if owner in (".", "..") or repo in (".", ".."):
        return None
    return f"{owner.lower()}/{repo.lower()}"


def _strip_refs_heads(raw: str) -> str:
    if raw.startswith("refs/heads/"):
        return raw[len("refs/heads/") :]
    return raw


def _all_positive_ints_listed(ids: Iterable[object], listed_people: frozenset[int]) -> bool:
    items = list(ids)
    if not items:
        return False
    return all(type(item) is int and item > 0 and item in listed_people for item in items)


def check_connector_scope(
    *,
    hire_spec: HireSpec,
    action: str,
    target_repo: str,
    branch: str | None = None,
    default_branch: str | None = None,
    expected_issue_number: int | None = None,
    actor_ids: Iterable[object] | None = None,
    reviewer_ids: Iterable[object] | None = None,
    pr_author_id: object | None = None,
    employee_actor_id: object | None = None,
    pr_is_draft: bool | None = None,
    push_only_forks: Iterable[str] = (),
) -> ScopeCheckResult:
    """Validate target repository, branch, numeric actors/reviewers, and PR ownership fail-closed."""
    norm_repo = _normalize_repo(target_repo)
    if norm_repo is None:
        return ScopeCheckResult(
            allowed=False,
            code="repo_not_in_hire_targets",
            detail=f"Invalid or malformed target repository: {target_repo!r}",
            target=str(target_repo or ""),
        )

    norm_forks = {nr for r in push_only_forks if (nr := _normalize_repo(r)) is not None}
    if action == "intake" and norm_repo in norm_forks:
        return ScopeCheckResult(
            allowed=False,
            code="fork_intake_denied",
            detail=f"Intake polling is permanently disabled on push-only fork {norm_repo}",
            target=norm_repo,
        )

    approved_targets = {nr for t in hire_spec.targets if (nr := _normalize_repo(t)) is not None}
    if norm_repo not in approved_targets:
        return ScopeCheckResult(
            allowed=False,
            code="repo_not_in_hire_targets",
            detail=f"Repository {norm_repo!r} is not in signed hire targets",
            target=norm_repo,
        )

    if branch is not None or action in ("git_push", "github_pr"):
        if not isinstance(branch, str) or not branch:
            return ScopeCheckResult(
                allowed=False,
                code="branch_pattern_denied",
                detail="Push target branch must be a non-empty string",
                target=norm_repo,
            )
        short_branch = _strip_refs_heads(branch)
        norm_default = _strip_refs_heads(default_branch.strip()).lower() if isinstance(default_branch, str) and default_branch.strip() else ""
        short_lower = short_branch.lower()
        if short_lower in PROTECTED_BRANCH_NAMES or (norm_default and short_lower == norm_default):
            return ScopeCheckResult(
                allowed=False,
                code="protected_branch_denied",
                detail=f"Refusing protected branch {short_branch!r} on {norm_repo}",
                target=f"{norm_repo}:{short_branch}",
            )
        if (
            not short_branch
            or ".." in short_branch
            or short_branch.startswith("/")
            or short_branch.endswith("/")
            or short_branch.endswith(".lock")
            or _BAD_REF_CHARS_RE.search(short_branch)
        ):
            return ScopeCheckResult(
                allowed=False,
                code="branch_pattern_denied",
                detail=f"Invalid git branch reference {branch!r}",
                target=f"{norm_repo}:{branch}",
            )
        if expected_issue_number is not None and (type(expected_issue_number) is not int or expected_issue_number <= 0):
            return ScopeCheckResult(
                allowed=False,
                code="invalid_issue_number",
                detail=f"expected_issue_number must be a positive integer, got {expected_issue_number!r}",
                target=f"{norm_repo}:{short_branch}",
            )

        if action in ("git_push", "github_pr"):
            branch_re = re.compile(rf"^atlas/{re.escape(hire_spec.employee)}/([0-9]+)-[a-z0-9-]{{1,40}}$")
            m = branch_re.fullmatch(short_branch)
            if m is None:
                return ScopeCheckResult(
                    allowed=False,
                    code="branch_pattern_denied",
                    detail=f"Branch {short_branch!r} must match ^atlas/{hire_spec.employee}/[0-9]+-[a-z0-9-]{{1,40}}$",
                    target=f"{norm_repo}:{short_branch}",
                )
            if expected_issue_number is not None and int(m.group(1)) != int(expected_issue_number):
                return ScopeCheckResult(
                    allowed=False,
                    code="branch_pattern_denied",
                    detail=(
                        f"Branch {short_branch!r} issue prefix {m.group(1)} does not match "
                        f"task issue #{expected_issue_number}"
                    ),
                    target=f"{norm_repo}:{short_branch}",
                )

    listed_set = frozenset(hire_spec.listed_people)
    if actor_ids is not None:
        if not _all_positive_ints_listed(actor_ids, listed_set):
            return ScopeCheckResult(
                allowed=False,
                code="unlisted_actor_denied",
                detail="All actor IDs must be positive integers in signed hire listed_people",
                target=norm_repo,
            )

    if reviewer_ids is not None or action == "github_request_review":
        if reviewer_ids is None or not _all_positive_ints_listed(reviewer_ids, listed_set):
            return ScopeCheckResult(
                allowed=False,
                code="unlisted_reviewer_denied",
                detail="All reviewer IDs must be positive integers in signed hire listed_people",
                target=norm_repo,
            )

    if action == "github_pr_reply":
        if (
            type(employee_actor_id) is not int
            or employee_actor_id <= 0
            or type(pr_author_id) is not int
            or pr_author_id != employee_actor_id
            or pr_is_draft is not True
        ):
            return ScopeCheckResult(
                allowed=False,
                code="pr_not_owned_by_employee",
                detail="Replies are restricted strictly to open draft pull requests authored by this employee",
                target=norm_repo,
            )

    return ScopeCheckResult(allowed=True, code="allowed", detail="Scope verified", target=norm_repo)


def enforce_connector_scope(**kwargs: object) -> ScopeCheckResult:
    """Enforce fail-closed E5 connector scope checks, raising `ScopeDeniedError` on denial."""
    res = check_connector_scope(**kwargs)  # type: ignore[arg-type]
    if not res.allowed:
        raise ScopeDeniedError(res.code, res.detail, target=res.target)
    return res
