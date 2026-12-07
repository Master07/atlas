"""Employee-facing typed GitHub connector tool definitions and single-action approval cards."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Sequence

from ..approvals import Confirmation
from ..employees.scope import ScopeDeniedError
from .base import Tool

GITHUB_CONNECTOR_TOOL_NAMES = frozenset(
    {
        "gh_read_issue",
        "gh_comment_issue",
        "gh_clone_repo",
        "gh_push_branch",
        "gh_open_draft_pr",
        "gh_request_review",
        "gh_read_pr_comments",
        "gh_reply_pr_comment",
    }
)


def build_github_approval_card(
    tool_name: str,
    args: dict[str, Any],
    *,
    flagged_ci_files: Sequence[str] = (),
) -> Confirmation:
    """Build a plain-English single-action approval card highlighting repo, target, and CI/dep changes."""
    if tool_name not in GITHUB_CONNECTOR_TOOL_NAMES:
        raise ValueError(f"Unsupported GitHub connector tool for approval card: {tool_name!r}")

    repo = str(args.get("repo") or "(unspecified repo)")
    issue_num = args.get("issue_number")
    pr_num = args.get("pr_number")
    branch = str(args.get("branch") or args.get("head") or "")
    ci_note = ""
    if flagged_ci_files:
        ci_note = f" Flagged build/CI/dependency files: {', '.join(flagged_ci_files)}."

    if tool_name == "gh_clone_repo":
        question = f"Clone {repo} into an isolated offline task folder?"
        reason = f"Creates an offline task clone of {repo} with hooks and remotes removed."
    elif tool_name == "gh_push_branch":
        question = f"Push branch {branch} to {repo}?{ci_note}"
        reason = f"Pushes verified employee commits from owner clean mirror to {repo}.{ci_note}"
    elif tool_name == "gh_open_draft_pr":
        question = f"Open a draft pull request in {repo} from {branch}?{ci_note}"
        reason = f"Creates a draft PR only (cannot merge or close PRs).{ci_note}"
    elif tool_name == "gh_request_review":
        reviewers = ", ".join(str(x) for x in (args.get("reviewer_ids") or args.get("reviewers") or ()))
        question = f"Request review from [{reviewers}] on {repo}#{pr_num}?"
        reason = f"Requests GitHub review only from listed numeric IDs on {repo}#{pr_num}."
    elif tool_name == "gh_comment_issue":
        question = f"Post a comment on {repo}#{issue_num}?"
        reason = f"Posts an issue comment on {repo}#{issue_num} after secret/canary scrubbing."
    elif tool_name == "gh_reply_pr_comment":
        question = f"Reply on draft pull request {repo}#{pr_num}?"
        reason = f"Posts a discussion reply only on the employee's own open draft PR {repo}#{pr_num}."
    elif tool_name == "gh_read_pr_comments":
        question = f"Read discussion comments on draft pull request {repo}#{pr_num}?"
        reason = f"Reads comments on {repo}#{pr_num} via short-lived owner-held token."
    else:  # gh_read_issue
        question = f"Read issue {repo}#{issue_num}?"
        reason = f"Reads issue {repo}#{issue_num} via short-lived owner-held token."

    preview_lines = [f"tool={tool_name}", f"repo={repo}"]
    if branch:
        preview_lines.append(f"branch={branch}")
    if issue_num is not None:
        preview_lines.append(f"issue_number={issue_num}")
    if pr_num is not None:
        preview_lines.append(f"pr_number={pr_num}")
    if flagged_ci_files:
        preview_lines.append(f"flagged_ci_files={', '.join(flagged_ci_files)}")

    return Confirmation(
        tool=tool_name,
        question=question,
        args=dict(args),
        reason=reason,
        preview="\n".join(preview_lines),
    )


def create_github_tool_specs(
    connector: Any,
    *,
    task_id: str,
    session_id: str,
    lifecycle_gen: int,
    task_dir: Path | None = None,
    source_mirror_root: Path | None = None,
) -> list[Tool]:
    """Instantiate the exact eight typed GitHub connector `Tool` objects bound to an active task."""

    def _clone_repo(repo: str) -> str:
        if task_dir is None or source_mirror_root is None:
            raise ScopeDeniedError(
                "clone_not_configured",
                "task_dir and source_mirror_root are required for gh_clone_repo",
                target=repo,
            )
        parts = [p for p in repo.strip().split("/") if p]
        if len(parts) != 2 or ".." in parts:
            raise ScopeDeniedError("invalid_repo_name", f"Invalid repository target: {repo!r}", target=repo)
        mirror_dir = Path(source_mirror_root) / parts[0] / parts[1]
        return str(
            connector.clone_repo_for_task(
                task_dir=Path(task_dir),
                source_mirror_dir=mirror_dir,
                repo=repo,
            )
        )

    return [
        Tool(
            name="gh_read_issue",
            description="Read a single verified issue on a hired repository.",
            parameters={
                "type": "object",
                "properties": {"repo": {"type": "string"}, "issue_number": {"type": "integer"}},
                "required": ["repo", "issue_number"],
            },
            risk="confirm",
            func=lambda repo, issue_number: str(
                connector.read_issue(
                    task_id=task_id,
                    session_id=session_id,
                    lifecycle_gen=lifecycle_gen,
                    repo=repo,
                    issue_number=int(issue_number),
                ).data
            ),
        ),
        Tool(
            name="gh_comment_issue",
            description="Comment on an issue in a hired repository.",
            parameters={
                "type": "object",
                "properties": {
                    "repo": {"type": "string"},
                    "issue_number": {"type": "integer"},
                    "body": {"type": "string"},
                },
                "required": ["repo", "issue_number", "body"],
            },
            risk="confirm",
            func=lambda repo, issue_number, body: str(
                connector.comment_issue(
                    task_id=task_id,
                    session_id=session_id,
                    lifecycle_gen=lifecycle_gen,
                    repo=repo,
                    issue_number=int(issue_number),
                    body=body,
                ).data
            ),
        ),
        Tool(
            name="gh_clone_repo",
            description="Clone a hired repository offline inside the active task folder.",
            parameters={
                "type": "object",
                "properties": {"repo": {"type": "string"}},
                "required": ["repo"],
            },
            risk="confirm",
            func=_clone_repo,
        ),
        Tool(
            name="gh_push_branch",
            description="Push an offline bundle branch atlas/<employee>/<issue>-<slug> via the owner broker.",
            parameters={
                "type": "object",
                "properties": {
                    "repo": {"type": "string"},
                    "branch": {"type": "string"},
                    "bundle_path": {"type": "string"},
                    "bundle_sha256": {"type": "string"},
                },
                "required": ["repo", "branch", "bundle_path", "bundle_sha256"],
            },
            risk="confirm",
            func=lambda repo, branch, bundle_path, bundle_sha256: str(
                connector.push_branch(
                    task_id=task_id,
                    session_id=session_id,
                    lifecycle_gen=lifecycle_gen,
                    repo=repo,
                    branch=branch,
                    bundle_path=Path(bundle_path),
                    bundle_sha256=bundle_sha256,
                ).data
            ),
        ),
        Tool(
            name="gh_open_draft_pr",
            description="Open a draft pull request from an employee branch.",
            parameters={
                "type": "object",
                "properties": {
                    "repo": {"type": "string"},
                    "head": {"type": "string"},
                    "base": {"type": "string"},
                    "title": {"type": "string"},
                    "body": {"type": "string"},
                },
                "required": ["repo", "head", "title", "body"],
            },
            risk="confirm",
            func=lambda repo, head, title, body, base="main": str(
                connector.open_draft_pr(
                    task_id=task_id,
                    session_id=session_id,
                    lifecycle_gen=lifecycle_gen,
                    repo=repo,
                    head=head,
                    base=base,
                    title=title,
                    body=body,
                ).data
            ),
        ),
        Tool(
            name="gh_request_review",
            description="Request PR review from listed numeric IDs after the owner marks the employee's open PR ready for review.",
            parameters={
                "type": "object",
                "properties": {
                    "repo": {"type": "string"},
                    "pr_number": {"type": "integer"},
                    "reviewer_ids": {"type": "array", "items": {"type": "integer"}},
                    "reviewer_logins": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["repo", "pr_number", "reviewer_ids", "reviewer_logins"],
            },
            risk="confirm",
            func=lambda repo, pr_number, reviewer_ids, reviewer_logins: str(
                connector.request_review(
                    task_id=task_id,
                    session_id=session_id,
                    lifecycle_gen=lifecycle_gen,
                    repo=repo,
                    pr_number=int(pr_number),
                    reviewer_ids=reviewer_ids,
                    reviewer_logins=reviewer_logins,
                ).data
            ),
        ),
        Tool(
            name="gh_read_pr_comments",
            description="Read discussion comments on the employee's own draft pull request.",
            parameters={
                "type": "object",
                "properties": {"repo": {"type": "string"}, "pr_number": {"type": "integer"}},
                "required": ["repo", "pr_number"],
            },
            risk="confirm",
            func=lambda repo, pr_number: str(
                connector.read_pr_comments(
                    task_id=task_id,
                    session_id=session_id,
                    lifecycle_gen=lifecycle_gen,
                    repo=repo,
                    pr_number=int(pr_number),
                ).data
            ),
        ),
        Tool(
            name="gh_reply_pr_comment",
            description="Reply to discussion comments on the employee's own open draft pull request.",
            parameters={
                "type": "object",
                "properties": {
                    "repo": {"type": "string"},
                    "pr_number": {"type": "integer"},
                    "body": {"type": "string"},
                },
                "required": ["repo", "pr_number", "body"],
            },
            risk="confirm",
            func=lambda repo, pr_number, body: str(
                connector.reply_pr_comment(
                    task_id=task_id,
                    session_id=session_id,
                    lifecycle_gen=lifecycle_gen,
                    repo=repo,
                    pr_number=int(pr_number),
                    body=body,
                ).data
            ),
        ),
    ]
