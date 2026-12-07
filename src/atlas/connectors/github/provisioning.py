"""Fail-closed GitHub provisioning checks: branch protection, rulesets, and App least privilege."""
from __future__ import annotations

from typing import Any
from urllib.parse import quote

from ...employees.hire import HireSpec
from .intake import GitHubHttpError, HttpGitHubIntakeClient

FORBIDDEN_APP_PERMISSIONS = frozenset(
    {
        "administration",
        "secrets",
        "workflows",
        "actions",
        "environments",
        "organization_administration",
        "organization_secrets",
    }
)


class GitHubProvisioningError(RuntimeError):
    """Raised when GitHub App permissions or repository branch protections violate policy."""


def _is_classic_protection_strong(prot: Any) -> bool:
    if not isinstance(prot, dict):
        return False
    reviews = prot.get("required_pull_request_reviews")
    if not isinstance(reviews, dict):
        return False
    req_count = reviews.get("required_approving_review_count")
    if type(req_count) is not int or req_count < 1:
        return False
    force_pushes = prot.get("allow_force_pushes")
    if isinstance(force_pushes, dict) and force_pushes.get("enabled") is True:
        return False
    return True


def _is_ruleset_strong(rules: Any) -> bool:
    if not isinstance(rules, list) or not rules:
        return False
    has_non_ff = False
    has_strong_pr = False
    for item in rules:
        if not isinstance(item, dict):
            continue
        r_type = str(item.get("type") or "").lower()
        if r_type == "non_fast_forward":
            has_non_ff = True
        elif r_type == "pull_request":
            params = item.get("parameters")
            req_count = params.get("required_approving_review_count") if isinstance(params, dict) else None
            if type(req_count) is int and req_count >= 1:
                has_strong_pr = True
    return has_non_ff and has_strong_pr


def _check_branch_protected(client: HttpGitHubIntakeClient, repo: str, branch: str) -> bool:
    encoded_branch = quote(branch, safe="")
    try:
        prot = client.get_json(f"/repos/{repo}/branches/{encoded_branch}/protection", repo_hint=repo)
        if _is_classic_protection_strong(prot):
            return True
    except GitHubHttpError as exc:
        if exc.status not in (403, 404):
            raise GitHubProvisioningError(
                f"Failed checking branch protection on {repo}@{branch}: HTTP {exc.status}"
            ) from exc

    try:
        rules = client.get_json(f"/repos/{repo}/rules/branches/{encoded_branch}", repo_hint=repo)
        if _is_ruleset_strong(rules):
            return True
    except GitHubHttpError as exc:
        if exc.status not in (403, 404):
            raise GitHubProvisioningError(
                f"Failed checking branch rulesets on {repo}@{branch}: HTTP {exc.status}"
            ) from exc

    return False


def verify_github_provisioning(
    *,
    hire_spec: HireSpec,
    client: HttpGitHubIntakeClient,
) -> dict[str, Any]:
    """Verify narrow GitHub App permissions, exact installed repos, and protected default/`main` branches."""
    app_info = client.get_json("/app", auth_kind="app")
    if not isinstance(app_info, dict) or not isinstance(app_info.get("permissions"), dict):
        raise GitHubProvisioningError("Unable to verify GitHub App permissions metadata (/app)")

    for perm_name, perm_level in app_info["permissions"].items():
        if str(perm_name).lower() in FORBIDDEN_APP_PERMISSIONS and str(perm_level).lower() not in (
            "",
            "none",
            "false",
        ):
            raise GitHubProvisioningError(
                f"GitHub App holds forbidden permission {perm_name!r}={perm_level!r}"
            )

    try:
        raw_repos = client.list_installation_repositories()
    except GitHubHttpError as exc:
        raise GitHubProvisioningError(str(exc)) from exc

    installed_repos: list[str] = []
    for entry in raw_repos:
        full_name = entry.get("full_name") if isinstance(entry, dict) else None
        if not isinstance(full_name, str) or "/" not in full_name:
            raise GitHubProvisioningError(f"Malformed repository entry in /installation/repositories: {entry!r}")
        installed_repos.append(full_name.lower())

    approved_targets = [t.lower() for t in hire_spec.targets]
    extra_repos = sorted(set(installed_repos) - set(approved_targets))
    if extra_repos:
        raise GitHubProvisioningError(
            f"GitHub App installation has access to unlisted repositories: {', '.join(extra_repos)}"
        )
    missing_repos = sorted(set(approved_targets) - set(installed_repos))
    if missing_repos:
        raise GitHubProvisioningError(
            f"GitHub App installation is missing hired repositories: {', '.join(missing_repos)}"
        )

    verified_branches: dict[str, list[str]] = {}
    for repo in hire_spec.targets:
        repo_meta = client.get_json(f"/repos/{repo}", repo_hint=repo)
        if not isinstance(repo_meta, dict):
            raise GitHubProvisioningError(f"Unable to read repository metadata for {repo}")
        default_branch = str(repo_meta.get("default_branch") or "main").strip() or "main"
        branches_to_check = [default_branch]
        if default_branch != "main":
            main_exists = True
            try:
                client.get_json(f"/repos/{repo}/branches/main", repo_hint=repo)
            except GitHubHttpError as exc:
                if exc.status == 404:
                    main_exists = False
            if main_exists:
                branches_to_check.append("main")
        for branch in branches_to_check:
            if not _check_branch_protected(client, repo, branch):
                raise GitHubProvisioningError(
                    f"Repository {repo} branch {branch!r} is missing required PR review and force-push protection"
                )
        verified_branches[repo] = branches_to_check

    return {
        "ok": True,
        "employee": hire_spec.employee,
        "verified_repos": list(hire_spec.targets),
        "verified_branches": verified_branches,
    }
