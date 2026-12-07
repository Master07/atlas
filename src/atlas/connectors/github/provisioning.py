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


def _check_branch_protected(
    client: HttpGitHubIntakeClient,
    repo: str,
    branch: str,
    *,
    admin_client: HttpGitHubIntakeClient | None = None,
) -> bool:
    inspect_client = admin_client or client
    encoded_branch = quote(branch, safe="")
    classic_forbidden = False
    try:
        prot = inspect_client.get_json(f"/repos/{repo}/branches/{encoded_branch}/protection", repo_hint=repo)
        if _is_classic_protection_strong(prot):
            return True
    except GitHubHttpError as exc:
        if exc.status == 403:
            classic_forbidden = True
        elif exc.status != 404:
            raise GitHubProvisioningError(
                f"Failed checking branch protection on {repo}@{branch}: HTTP {exc.status}"
            ) from exc

    try:
        rules = inspect_client.get_json(f"/repos/{repo}/rules/branches/{encoded_branch}", repo_hint=repo)
        if _is_ruleset_strong(rules):
            return True
    except GitHubHttpError as exc:
        if exc.status not in (403, 404):
            raise GitHubProvisioningError(
                f"Failed checking branch rulesets on {repo}@{branch}: HTTP {exc.status}"
            ) from exc

    if classic_forbidden and admin_client is None:
        raise GitHubProvisioningError(
            f"Repository {repo} branch {branch!r} classic branch protection returned HTTP 403 under employee App credentials; pass an owner-side read-only admin_client or protect the branch with a ruleset"
        )

    return False


def _is_employee_branch_ruleset_strong(rs: Any, *, employee: str, app_id: int) -> bool:
    """Verify an active branch ruleset restricts creation/update/non-FF on `atlas/<employee>/**` to `app_id` only."""
    if not isinstance(rs, dict):
        return False
    if str(rs.get("target") or "").lower() != "branch":
        return False
    if str(rs.get("enforcement") or "").lower() != "active":
        return False
    conditions = rs.get("conditions")
    ref_name = conditions.get("ref_name") if isinstance(conditions, dict) else None
    if not isinstance(ref_name, dict):
        return False
    include = ref_name.get("include")
    exclude = ref_name.get("exclude")
    accepted_includes = {f"refs/heads/atlas/{employee}/**", f"refs/heads/atlas/{employee}/*"}
    if not isinstance(include, list) or not any(item in accepted_includes for item in include):
        return False
    if exclude is not None and exclude != []:
        return False
    rules = rs.get("rules")
    if not isinstance(rules, list) or not rules:
        return False
    rule_types = {str(r.get("type") or "").lower() for r in rules if isinstance(r, dict)}
    if not {"creation", "update", "non_fast_forward"}.issubset(rule_types):
        return False
    bypass_actors = rs.get("bypass_actors")
    if not isinstance(bypass_actors, list) or not bypass_actors:
        return False
    for actor in bypass_actors:
        if not isinstance(actor, dict):
            return False
        if str(actor.get("actor_type") or "") != "Integration":
            return False
        if type(actor.get("actor_id")) is not int or actor.get("actor_id") != app_id:
            return False
        if str(actor.get("bypass_mode") or "").lower() != "always":
            return False
    return True


def _check_employee_branch_ruleset(
    client: HttpGitHubIntakeClient,
    repo: str,
    *,
    employee: str,
    app_id: int,
    admin_client: HttpGitHubIntakeClient | None = None,
) -> int | None:
    inspect_client = admin_client or client
    try:
        rulesets = inspect_client.list_repo_rulesets(repo, includes_parents=True)
    except GitHubHttpError as exc:
        if exc.status == 403 and admin_client is None:
            raise GitHubProvisioningError(
                f"Repository {repo} rulesets returned HTTP 403 under employee App credentials; pass an owner-side read-only admin_client"
            ) from exc
        if exc.status in (403, 404):
            return None
        raise GitHubProvisioningError(f"Failed listing rulesets for {repo}: HTTP {exc.status}") from exc

    for rs in rulesets:
        if not isinstance(rs, dict):
            continue
        if str(rs.get("target") or "").lower() != "branch":
            continue
        if str(rs.get("enforcement") or "").lower() != "active":
            continue
        detail: Any = rs
        if any(k not in rs for k in ("conditions", "rules", "bypass_actors")):
            rs_id = rs.get("id")
            if type(rs_id) is not int or rs_id <= 0:
                continue
            try:
                detail = inspect_client.get_json(f"/repos/{repo}/rulesets/{rs_id}", repo_hint=repo)
            except GitHubHttpError as exc:
                if exc.status in (403, 404):
                    continue
                raise GitHubProvisioningError(
                    f"Failed checking ruleset {rs_id} on {repo}: HTTP {exc.status}"
                ) from exc
        if _is_employee_branch_ruleset_strong(detail, employee=employee, app_id=app_id):
            resolved_id = detail.get("id") if isinstance(detail, dict) else rs.get("id")
            return int(resolved_id) if type(resolved_id) is int and resolved_id > 0 else 1
    return None


def verify_github_provisioning(
    *,
    hire_spec: HireSpec,
    client: HttpGitHubIntakeClient,
    admin_client: HttpGitHubIntakeClient | None = None,
) -> dict[str, Any]:
    """Verify narrow GitHub App permissions, exact installed repos, default/`main` protection, and App-only employee branch ruleset."""
    app_info = client.get_json("/app", auth_kind="app")
    if not isinstance(app_info, dict) or not isinstance(app_info.get("permissions"), dict):
        raise GitHubProvisioningError("Unable to verify GitHub App permissions metadata (/app)")
    app_id = app_info.get("id")
    if type(app_id) is not int or app_id <= 0:
        raise GitHubProvisioningError("Unable to verify GitHub App numeric id (/app)")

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
    verified_emp_rulesets: dict[str, int] = {}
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
            if not _check_branch_protected(client, repo, branch, admin_client=admin_client):
                raise GitHubProvisioningError(
                    f"Repository {repo} branch {branch!r} is missing required PR review and force-push protection"
                )
        emp_ruleset_id = _check_employee_branch_ruleset(
            client, repo, employee=hire_spec.employee, app_id=app_id, admin_client=admin_client
        )
        if emp_ruleset_id is None:
            raise GitHubProvisioningError(
                f"Repository {repo} is missing an active App-only push ruleset protecting refs/heads/atlas/{hire_spec.employee}/**"
            )
        verified_branches[repo] = branches_to_check
        verified_emp_rulesets[repo] = emp_ruleset_id

    return {
        "ok": True,
        "employee": hire_spec.employee,
        "verified_repos": list(hire_spec.targets),
        "verified_branches": verified_branches,
        "verified_employee_branch_rulesets": verified_emp_rulesets,
        "used_admin_client": admin_client is not None,
    }
