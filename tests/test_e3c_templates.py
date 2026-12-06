"""Failing-first tests for Phase E3c Deliverable 2: role templates & settings compiler."""
from __future__ import annotations

import hashlib
import os
import time
import tomllib
from dataclasses import replace
from decimal import Decimal
from pathlib import Path

import pytest

from atlas.config import Settings
from atlas.employees.hire import (
    HireSpec,
    HireValidationError,
    ModelPriceSpec,
    TemplateChangeSpec,
    load_and_verify_hire,
    load_and_verify_template_changes,
    sign_and_write_hire,
)
from atlas.employees.signing import (
    GENESIS_PREV_HASH,
    DecisionSigner,
    DecisionVerifier,
    InMemoryKeyStore,
    generate_owner_ed25519_key,
)
from atlas.employees.templates import (
    JUNO_PILOT_TEMPLATE,
    CompiledEmployeeConfig,
    RoleTemplate,
    TemplateCompilationError,
    TemplateJobSpec,
    TemplateWideningError,
    apply_template_update,
    compile_role_template,
    role_template_from_dict,
    role_template_from_toml,
    template_sha256,
    verify_compiled_config_hash,
    verify_template_narrowing,
)


def _setup_signer(tmp_path: Path):
    ks = InMemoryKeyStore()
    keys_path = tmp_path / "trust" / "owner-keys.json"
    pub = generate_owner_ed25519_key(ks, keys_path)
    verifier = DecisionVerifier(keys_path)
    signer = DecisionSigner(ks, verifier)
    return ks, pub, keys_path, verifier, signer


def test_juno_pilot_template_compiles_default_deny_and_pins_sha256(tmp_path: Path) -> None:
    base_dir = tmp_path / "atlas_root"
    out_cfg = base_dir / "employees" / "juno" / "control" / "config.toml"

    compiled = compile_role_template(
        JUNO_PILOT_TEMPLATE,
        employee="juno",
        employee_id="emp_juno_001",
        base_dir=base_dir,
        output_path=out_cfg,
    )
    assert isinstance(compiled, CompiledEmployeeConfig)
    assert out_cfg.exists()
    assert (os.stat(out_cfg).st_mode & 0o777) == 0o640

    raw_bytes = out_cfg.read_bytes()
    assert compiled.config_sha256 == hashlib.sha256(raw_bytes).hexdigest()
    verify_compiled_config_hash(out_cfg, compiled.config_sha256)

    parsed = tomllib.loads(raw_bytes.decode("utf-8"))
    settings = Settings(**parsed)
    assert settings.employee.enabled is True
    assert settings.employee.name == "juno"
    assert settings.employee.employee_id == "emp_juno_001"
    assert settings.state_dir == (base_dir / "employees" / "juno" / "control").resolve()
    assert settings.policy.shell_sandbox == "employee"
    assert settings.policy.host_allowlist_default_deny is True
    assert settings.policy.browser_allowlist == []
    assert settings.policy.allow_browser is False
    assert settings.policy.security_enabled is False
    assert settings.memory_autolog is False
    assert settings.memory.note_days == 0
    assert settings.lifecycle.budget_auto_rearm is False
    assert settings.usage.enabled is True
    assert settings.employee.model_price_usd is not None
    assert "fs_read" in (settings.policy.tool_allowlist or [])
    for forbidden_tool in (
        "web_fetch",
        "web_search",
        "browser_open",
        "skill_propose",
        "tool_propose",
        "task_propose",
        "security_nuclei",
    ):
        assert forbidden_tool not in (settings.policy.tool_allowlist or [])
    assert settings.policy.shell_allowlist
    assert "curl" not in settings.policy.shell_allowlist


def test_generic_role_template_compiler_and_toml_loader(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Ensure cwd under repo (/Users/...) never falsely rejects relative work_dir folders
    repo_root = Path(__file__).resolve().parents[1]
    monkeypatch.chdir(repo_root)
    toml_doc = """
template_id = "docs_reviewer"
template_version = "1.0"
role = "docs_reviewer"
description = "Read-only documentation reviewer"
provider = "openai"
model = "gpt-5-mini"
monthly_budget_usd = "15.00"
policy_mode = "readonly"
tool_allowlist = ["fs_list", "fs_read", "fs_search"]
shell_allowlist = ["git", "ls"]
allowed_folders = ["docs"]
denied_folders = []
allowed_hosts = ["docs.python.org"]
allow_browser = false
security_enabled = false

[model_price_usd]
input = "0.25"
cached_input = "0.025"
output = "2.00"
cache_write = "0.3125"

[[jobs]]
name = "nightly_docs_check"
cron = "0 2 * * *"
instruction = "Inspect docs links"
enabled = false
"""
    tpath = tmp_path / "template.toml"
    tpath.write_text(toml_doc, encoding="utf-8")
    tpl = role_template_from_toml(tpath)
    assert tpl.template_id == "docs_reviewer"
    assert tpl.policy_mode == "readonly"
    assert tpl.jobs[0].name == "nightly_docs_check"

    base_dir = tmp_path / "atlas_root"
    compiled = compile_role_template(
        tpl,
        employee="docbot",
        employee_id="emp_doc_001",
        base_dir=base_dir,
    )
    assert compiled.settings.policy.mode == "readonly"
    assert compiled.settings.policy.browser_allowlist == ["docs.python.org"]
    assert compiled.settings.policy.host_allowlist_default_deny is True
    assert len(compiled.settings.jobs) == 1
    assert compiled.settings.jobs[0].enabled is False

    # Reject template with /Users root or empty shell_allowlist when shell_run is allowed
    with pytest.raises(TemplateCompilationError, match="/Users|/Volumes"):
        compile_role_template(
            tpl,
            employee="docbot",
            employee_id="emp_doc_001",
            base_dir=Path("/Users/alice/bad_root"),
        )

    bad_shell_tpl = RoleTemplate(
        template_id="bad",
        template_version="1",
        role="dev",
        description="Bad shell allowlist",
        provider="openai",
        model="gpt-5-mini",
        model_price_usd=JUNO_PILOT_TEMPLATE.model_price_usd,
        monthly_budget_usd=Decimal("10"),
        tool_allowlist=("fs_read", "shell_run"),
        shell_allowlist=(),
        allowed_folders=("repos",),
    )
    with pytest.raises(TemplateCompilationError, match="shell_allowlist"):
        compile_role_template(
            bad_shell_tpl,
            employee="juno",
            employee_id="emp_juno_1",
            base_dir=base_dir,
        )


def test_narrow_only_updates_permitted_and_signed(tmp_path: Path) -> None:
    _, pub, keys_path, _, signer = _setup_signer(tmp_path)
    base_dir = tmp_path / "atlas_root"
    decisions_path = base_dir / "shared" / "decisions.jsonl"
    out_cfg = base_dir / "employees" / "juno" / "control" / "config.toml"

    base_tpl = RoleTemplate(
        template_id="custom_dev",
        template_version="1",
        role="junior_developer",
        description="Base template",
        provider="openai",
        model="gpt-5-mini",
        model_price_usd=JUNO_PILOT_TEMPLATE.model_price_usd,
        monthly_budget_usd=Decimal("25.00"),
        policy_mode="normal",
        tool_allowlist=("fs_list", "fs_read", "fs_write", "fs_delete", "shell_run"),
        shell_allowlist=("git", "python3", "pytest", "ruff"),
        allowed_folders=("repos", "docs"),
        path_rules=(("repos", "auto"), ("docs", "ask")),
        allowed_hosts=("*.example.com", "status.acme.test"),
        jobs=(
            TemplateJobSpec(name="poll", cron="*/15 * * * *", instruction="Poll", enabled=True),
        ),
    )
    narrower_tpl = RoleTemplate(
        template_id="custom_dev",
        template_version="2",
        role="junior_developer",
        description="Narrowed template",
        provider="openai",
        model="gpt-5-mini",
        model_price_usd=JUNO_PILOT_TEMPLATE.model_price_usd,
        monthly_budget_usd=Decimal("15.00"),
        policy_mode="readonly",
        tool_allowlist=("fs_list", "fs_read", "shell_run"),
        shell_allowlist=("git", "pytest"),
        allowed_folders=("repos",),
        path_rules=(("repos", "ask"),),
        allowed_hosts=("api.example.com",),
        jobs=(
            TemplateJobSpec(name="poll", cron="*/15 * * * *", instruction="Poll", enabled=False),
        ),
    )
    verify_template_narrowing(base_tpl, narrower_tpl)

    now = int(time.time())
    compiled = apply_template_update(
        old_template=base_tpl,
        new_template=narrower_tpl,
        employee="juno",
        employee_id="emp_juno_001",
        base_dir=base_dir,
        output_path=out_cfg,
        decisions_path=decisions_path,
        signer=signer,
        key_id=pub.key_id,
        summary="Drop write tools, drop ruff, tighten mode/budget, narrow hosts",
        now=now,
    )
    assert compiled.config_sha256 == hashlib.sha256(out_cfg.read_bytes()).hexdigest()
    changes = load_and_verify_template_changes(
        decisions_path=decisions_path,
        owner_keys_path=keys_path,
        template_id="custom_dev",
        now=now + 5,
    )
    assert len(changes) == 1
    assert changes[0]["payload"]["previous_sha256"] == template_sha256(base_tpl)
    assert changes[0]["payload"]["template_sha256"] == template_sha256(narrower_tpl)


def _base_tpl() -> RoleTemplate:
    return RoleTemplate(
        template_id="custom_dev",
        template_version="1",
        role="junior_developer",
        description="Base",
        provider="openai",
        model="gpt-5-mini",
        model_price_usd=JUNO_PILOT_TEMPLATE.model_price_usd,
        monthly_budget_usd=Decimal("20.00"),
        max_output_tokens=4096,
        max_call_cost_usd=Decimal("0.25"),
        policy_mode="normal",
        tool_allowlist=("fs_list", "fs_read", "shell_run"),
        shell_allowlist=("git", "pytest"),
        allowed_folders=("repos",),
        denied_folders=("repos/secrets",),
        path_rules=(("repos", "ask"), ("repos/secrets", "deny")),
        allowed_hosts=("api.example.com",),
        allow_browser=False,
        security_enabled=False,
        auto_approve=(),
        allowed_exec_paths=("/usr/bin", "/bin"),
        jobs=(TemplateJobSpec(name="poll", cron="*/10 * * * *", instruction="Check", enabled=False),),
        task_max_minutes=Decimal("20"),
        task_max_steps=30,
        task_max_spend_usd=Decimal("2.00"),
    )


@pytest.mark.parametrize(
    "label,overrides",
    [
        ("add_tool", {"tool_allowlist": ("fs_list", "fs_read", "shell_run", "web_fetch")}),
        ("add_shell_prog", {"shell_allowlist": ("git", "pytest", "curl")}),
        ("clear_shell_allowlist", {"shell_allowlist": ()}),
        ("add_host", {"allowed_hosts": ("api.example.com", "evil.test")}),
        ("broaden_host_wildcard", {"allowed_hosts": ("*.example.com",)}),
        ("enable_browser", {"allow_browser": True}),
        ("enable_security", {"security_enabled": True}),
        ("add_folder", {"allowed_folders": ("repos", "extra")}),
        ("drop_deny_folder", {"denied_folders": ()}),
        ("relax_path_rule_ask_to_auto", {"path_rules": (("repos", "auto"), ("repos/secrets", "deny"))}),
        ("relax_path_rule_deny_to_ask", {"path_rules": (("repos", "ask"), ("repos/secrets", "ask"))}),
        ("widen_policy_mode", {"policy_mode": "full-auto"}),
        ("raise_budget", {"monthly_budget_usd": Decimal("25.00")}),
        ("raise_output_tokens", {"max_output_tokens": 8192}),
        ("raise_call_cost", {"max_call_cost_usd": Decimal("1.00")}),
        ("unbounded_call_cost", {"max_call_cost_usd": None}),
        ("add_exec_path", {"allowed_exec_paths": ("/usr/bin", "/bin", "/opt/tools/bin")}),
        ("add_auto_approve", {"auto_approve": ("shell_run",)}),
        ("enable_job", {"jobs": (TemplateJobSpec(name="poll", cron="*/10 * * * *", instruction="Check", enabled=True),)}),
        ("add_job", {"jobs": (
            TemplateJobSpec(name="poll", cron="*/10 * * * *", instruction="Check", enabled=False),
            TemplateJobSpec(name="extra", cron="* * * * *", instruction="Run", enabled=True),
        )}),
        ("clear_allowed_folders", {"allowed_folders": ()}),
        ("raise_task_spend", {"task_max_spend_usd": Decimal("5.00")}),
    ],
)
def test_widening_vectors_rejected_without_hire_or_widening_decision(
    label: str, overrides: dict, tmp_path: Path
) -> None:
    from dataclasses import replace

    old = _base_tpl()
    new = replace(old, **overrides, template_version="2")
    with pytest.raises(TemplateWideningError):
        verify_template_narrowing(old, new)

    _, pub, keys_path, _, signer = _setup_signer(tmp_path)
    with pytest.raises(TemplateWideningError):
        apply_template_update(
            old_template=old,
            new_template=new,
            employee="juno",
            employee_id="emp_juno_001",
            base_dir=tmp_path / "atlas_root",
            decisions_path=tmp_path / "shared" / "decisions.jsonl",
            signer=signer,
            key_id=pub.key_id,
            summary=f"Attempt widening: {label}",
        )


def test_widening_allowed_when_backed_by_new_signed_hire_or_widening_decision(tmp_path: Path) -> None:
    _, pub, keys_path, verifier, signer = _setup_signer(tmp_path)
    base_dir = tmp_path / "atlas_root"
    emp_ctrl = base_dir / "employees" / "juno" / "control"
    emp_ctrl.mkdir(parents=True)
    shared_decisions = base_dir / "shared" / "decisions.jsonl"
    emp_decisions = emp_ctrl / "decisions.jsonl"

    old = _base_tpl()
    widened = RoleTemplate(
        **{
            **old.__dict__,
            "template_version": "2",
            "tool_allowlist": ("fs_list", "fs_read", "fs_write", "shell_run"),
            "monthly_budget_usd": Decimal("30.00"),
        }
    )
    out_cfg = emp_ctrl / "config.toml"
    compiled_new = compile_role_template(
        widened,
        employee="juno",
        employee_id="emp_juno_001",
        base_dir=base_dir,
        output_path=out_cfg,
    )

    now = int(time.time())
    hire_spec = HireSpec(
        employee="juno",
        employee_id="emp_juno_001",
        role=widened.role,
        client="acme",
        owner="alice",
        listed_people=(12345,),
        targets=("acme/widget",),
        model=widened.model,
        model_price_usd=widened.model_price_usd,
        monthly_budget_usd=widened.monthly_budget_usd,
        tool_allowlist=widened.tool_allowlist,
        config_sha256=compiled_new.config_sha256,
        role_pack_sha256="b" * 64,
        issued_at=now,
        valid_until=now + 86400 * 30,
    )
    sign_and_write_hire(
        control_dir=emp_ctrl,
        decisions_path=emp_decisions,
        signer=signer,
        key_id=pub.key_id,
        spec=hire_spec,
        compiled_config_path=out_cfg,
    )
    # Re-compiling / recording template_change backed by the verified active hire/widening decision succeeds
    updated = apply_template_update(
        old_template=old,
        new_template=widened,
        employee="juno",
        employee_id="emp_juno_001",
        base_dir=base_dir,
        output_path=out_cfg,
        decisions_path=shared_decisions,
        signer=signer,
        key_id=pub.key_id,
        summary="Signed hire authorizes fs_write and $30 monthly budget",
        employee_decisions_path=emp_decisions,
        owner_keys_path=keys_path,
        now=now + 10,
    )
    assert updated.config_sha256 == compiled_new.config_sha256


def test_role_template_from_dict_strict_types_and_scoped_widening(tmp_path: Path) -> None:
    with pytest.raises(TemplateCompilationError, match="missing|required"):
        role_template_from_dict({"template_id": "incomplete"})

    bad_bool_dict = {
        "template_id": "t1",
        "template_version": "1",
        "role": "dev",
        "description": "Strict bool check",
        "provider": "openai",
        "model": "gpt-5-mini",
        "model_price_usd": {
            "input": "0.25",
            "cached_input": "0.025",
            "output": "2.00",
            "cache_write": "0.3125",
        },
        "monthly_budget_usd": "10",
        "tool_allowlist": ["fs_read"],
        "shell_allowlist": ["ls"],
        "allowed_folders": ["repos"],
        "allow_browser": "false",
    }
    with pytest.raises(TemplateCompilationError, match="allow_browser"):
        role_template_from_dict(bad_bool_dict)

    bad_int_dict = dict(bad_bool_dict, allow_browser=False, max_output_tokens=True)
    with pytest.raises(TemplateCompilationError, match="max_output_tokens"):
        role_template_from_dict(bad_int_dict)

    # Signed widening decision (budget only) allows raising budget, NOT sneaking in curl/browser/extra host
    _, pub, keys_path, _, signer = _setup_signer(tmp_path)
    base_dir = tmp_path / "atlas_root2"
    emp_ctrl = base_dir / "employees" / "juno" / "control"
    emp_ctrl.mkdir(parents=True)
    emp_decisions = emp_ctrl / "decisions.jsonl"
    out_cfg = emp_ctrl / "config.toml"

    old = _base_tpl()
    old_compiled = compile_role_template(
        old,
        employee="juno",
        employee_id="emp_juno_002",
        base_dir=base_dir,
        output_path=out_cfg,
    )
    now = int(time.time())
    hire_spec = HireSpec(
        employee="juno",
        employee_id="emp_juno_002",
        role=old.role,
        client="acme",
        owner="alice",
        listed_people=(12345,),
        targets=("acme/widget",),
        model=old.model,
        model_price_usd=old.model_price_usd,
        monthly_budget_usd=old.monthly_budget_usd,
        tool_allowlist=old.tool_allowlist,
        config_sha256=old_compiled.config_sha256,
        role_pack_sha256="b" * 64,
        issued_at=now,
        valid_until=now + 86400 * 30,
    )
    sign_and_write_hire(
        control_dir=emp_ctrl,
        decisions_path=emp_decisions,
        signer=signer,
        key_id=pub.key_id,
        spec=hire_spec,
        compiled_config_path=out_cfg,
    )
    signer.append_decision(
        emp_decisions,
        kind="widening",
        employee="juno",
        employee_id="emp_juno_002",
        valid_until=now + 86400 * 10,
        payload={
            "autonomy_level": "probation",
            "tasks_completed": 25,
            "suspensions_since_hire": 0,
            "reason": "Raise monthly budget after 25 tasks",
            "budget_usd": "35.00",
        },
        key_id=pub.key_id,
        now=now + 5,
    )

    shared_decisions_2 = base_dir / "shared" / "decisions.jsonl"
    budget_only_tpl = RoleTemplate(
        **{**old.__dict__, "template_version": "2", "monthly_budget_usd": Decimal("35.00")}
    )
    # Without signed template_change (since new budget config SHA isn't pinned in hire), refuses to overwrite out_cfg
    with pytest.raises(TemplateCompilationError):
        apply_template_update(
            old_template=old,
            new_template=budget_only_tpl,
            employee="juno",
            employee_id="emp_juno_002",
            base_dir=base_dir,
            output_path=out_cfg,
            employee_decisions_path=emp_decisions,
            owner_keys_path=keys_path,
            now=now + 10,
        )

    compiled_widened = apply_template_update(
        old_template=old,
        new_template=budget_only_tpl,
        employee="juno",
        employee_id="emp_juno_002",
        base_dir=base_dir,
        output_path=out_cfg,
        decisions_path=shared_decisions_2,
        signer=signer,
        key_id=pub.key_id,
        summary="Signed widening authorizes $35 budget",
        employee_decisions_path=emp_decisions,
        owner_keys_path=keys_path,
        now=now + 10,
    )
    assert compiled_widened.settings.lifecycle.monthly_budget_usd == 35.0

    # Sneaking curl / extra host / allow_browser alongside budget widening MUST still fail closed
    for extra_bad in (
        {"shell_allowlist": ("git", "pytest", "curl")},
        {"allowed_hosts": ("api.example.com", "evil.example")},
        {"allow_browser": True},
        {"tool_allowlist": ("fs_list", "fs_read", "fs_write", "shell_run")},
    ):
        sneaky = RoleTemplate(
            **{**old.__dict__, **extra_bad, "template_version": "3", "monthly_budget_usd": Decimal("35.00")}
        )
        with pytest.raises(TemplateWideningError):
            apply_template_update(
                old_template=old,
                new_template=sneaky,
                employee="juno",
                employee_id="emp_juno_002",
                base_dir=base_dir,
                employee_decisions_path=emp_decisions,
                owner_keys_path=keys_path,
                now=now + 15,
            )


def test_task_defaults_allowed_folders_policy_and_narrow_config_pinning(tmp_path: Path) -> None:
    import atlas.tools  # noqa: F401
    from atlas.employees.hire import load_and_verify_hire
    from atlas.safety.policy import decide
    from atlas.tasks.store import check_limits
    from atlas.tools import get_tool

    base_dir = tmp_path / "atlas_root3"
    compiled_juno = compile_role_template(
        JUNO_PILOT_TEMPLATE,
        employee="juno",
        employee_id="emp_juno_003",
        base_dir=base_dir,
    )
    # P2-2: check_limits(settings, None) must succeed for JUNO_PILOT_TEMPLATE and tighter custom templates
    limits_juno = check_limits(compiled_juno.settings, None)
    assert limits_juno["steps"] <= 40
    assert limits_juno["minutes"] <= 30.0
    assert limits_juno["spend_usd"] <= 5.0

    tight_tpl = RoleTemplate(
        **{
            **JUNO_PILOT_TEMPLATE.__dict__,
            "task_max_minutes": Decimal("10"),
            "task_max_steps": 15,
            "task_max_spend_usd": Decimal("0.50"),
        }
    )
    compiled_tight = compile_role_template(
        tight_tpl,
        employee="juno",
        employee_id="emp_juno_003",
        base_dir=base_dir,
    )
    limits_tight = check_limits(compiled_tight.settings, None)
    assert limits_tight["steps"] <= 15
    assert limits_tight["minutes"] <= 10.0
    assert limits_tight["spend_usd"] <= 0.5

    # P2-3: Implicit workspace must NOT grant unapproved siblings under work/
    work_dir = base_dir / "employees" / "juno" / "work"
    (work_dir / "repos").mkdir(parents=True, exist_ok=True)
    (work_dir / "tasks").mkdir(parents=True, exist_ok=True)
    (work_dir / "not-approved").mkdir(parents=True, exist_ok=True)
    (work_dir / "repos" / "app.py").write_text("ok\n", encoding="utf-8")
    (work_dir / "tasks" / "t1.txt").write_text("ok\n", encoding="utf-8")
    (work_dir / "not-approved" / "secret.txt").write_text("nope\n", encoding="utf-8")

    fs_read = get_tool("fs_read")
    dec_repo, _ = decide(fs_read, {"path": str(work_dir / "repos" / "app.py")}, compiled_juno.settings)
    dec_task, _ = decide(fs_read, {"path": str(work_dir / "tasks" / "t1.txt")}, compiled_juno.settings)
    dec_unapproved, _ = decide(
        fs_read, {"path": str(work_dir / "not-approved" / "secret.txt")}, compiled_juno.settings
    )
    assert dec_repo != "deny"
    assert dec_task != "deny"
    assert dec_unapproved == "deny"

    # Narrowing allowed_folders from (repos, tasks) -> (repos,) removes tasks/ access
    repos_only = RoleTemplate(**{**JUNO_PILOT_TEMPLATE.__dict__, "allowed_folders": ("repos",), "path_rules": (("repos", "ask"),)})
    compiled_repos_only = compile_role_template(
        repos_only,
        employee="juno",
        employee_id="emp_juno_003",
        base_dir=base_dir,
    )
    dec_task_after, _ = decide(fs_read, {"path": str(work_dir / "tasks" / "t1.txt")}, compiled_repos_only.settings)
    assert dec_task_after == "deny"

    # P2-4: Path-rule narrowing must account for full-auto and auto_approve defaults
    full_auto_ask = RoleTemplate(**{**_base_tpl().__dict__, "policy_mode": "full-auto", "path_rules": (("repos", "ask"),)})
    full_auto_no_rule = RoleTemplate(**{**full_auto_ask.__dict__, "template_version": "2", "path_rules": ()})
    with pytest.raises(TemplateWideningError):
        verify_template_narrowing(full_auto_ask, full_auto_no_rule)

    auto_app_ask = RoleTemplate(**{**_base_tpl().__dict__, "auto_approve": ("fs_write",), "path_rules": (("repos", "ask"),)})
    auto_app_no_rule = RoleTemplate(**{**auto_app_ask.__dict__, "template_version": "2", "path_rules": ()})
    with pytest.raises(TemplateWideningError):
        verify_template_narrowing(auto_app_ask, auto_app_no_rule)

    # P2-7: Narrow template update preserves config_sha256 verification via signed template_change
    _, pub, keys_path, _, signer = _setup_signer(tmp_path)
    emp_ctrl = base_dir / "employees" / "juno" / "control"
    emp_ctrl.mkdir(parents=True, exist_ok=True)
    emp_decisions = emp_ctrl / "decisions.jsonl"
    shared_decisions = base_dir / "shared" / "decisions.jsonl"
    cfg_path = emp_ctrl / "config.toml"

    c1 = compile_role_template(
        JUNO_PILOT_TEMPLATE,
        employee="juno",
        employee_id="emp_juno_003",
        base_dir=base_dir,
        output_path=cfg_path,
    )
    now = int(time.time())
    hspec = HireSpec(
        employee="juno",
        employee_id="emp_juno_003",
        role=JUNO_PILOT_TEMPLATE.role,
        client="acme",
        owner="alice",
        listed_people=(12345,),
        targets=("acme/widget",),
        model=JUNO_PILOT_TEMPLATE.model,
        model_price_usd=JUNO_PILOT_TEMPLATE.model_price_usd,
        monthly_budget_usd=JUNO_PILOT_TEMPLATE.monthly_budget_usd,
        tool_allowlist=JUNO_PILOT_TEMPLATE.tool_allowlist,
        config_sha256=c1.config_sha256,
        role_pack_sha256="b" * 64,
        issued_at=now,
        valid_until=now + 86400 * 30,
    )
    sign_and_write_hire(
        control_dir=emp_ctrl,
        decisions_path=emp_decisions,
        signer=signer,
        key_id=pub.key_id,
        spec=hspec,
        compiled_config_path=cfg_path,
    )

    narrowed = RoleTemplate(
        **{
            **JUNO_PILOT_TEMPLATE.__dict__,
            "template_version": "2",
            "tool_allowlist": ("fs_list", "fs_read", "shell_run"),
        }
    )
    # Refuses to overwrite config.toml with new hash if no signed template_change/hire provided
    with pytest.raises(TemplateCompilationError):
        apply_template_update(
            old_template=JUNO_PILOT_TEMPLATE,
            new_template=narrowed,
            employee="juno",
            employee_id="emp_juno_003",
            base_dir=base_dir,
            output_path=cfg_path,
            now=now + 5,
        )

    c2 = apply_template_update(
        old_template=JUNO_PILOT_TEMPLATE,
        new_template=narrowed,
        employee="juno",
        employee_id="emp_juno_003",
        base_dir=base_dir,
        output_path=cfg_path,
        decisions_path=shared_decisions,
        signer=signer,
        key_id=pub.key_id,
        summary="Narrow to read-only file tools",
        now=now + 10,
    )
    assert c2.config_sha256 != c1.config_sha256

    verified = load_and_verify_hire(
        control_dir=emp_ctrl,
        owner_keys_path=keys_path,
        config_path=cfg_path,
        template_decisions_path=shared_decisions,
        require_config_match=True,
        now=now + 20,
    )
    assert verified.config_sha256_verified is True
    assert verified.effective_config_sha256 == c2.config_sha256

    # Without template_decisions_path, old hire rejects swapped config_sha256; tampering config fails closed
    cfg_path.write_text(cfg_path.read_text(encoding="utf-8") + "\n# tamper\n", encoding="utf-8")
    with pytest.raises(Exception, match="config_sha256"):
        load_and_verify_hire(
            control_dir=emp_ctrl,
            owner_keys_path=keys_path,
            config_path=cfg_path,
            template_decisions_path=shared_decisions,
            require_config_match=True,
            now=now + 20,
        )


def test_readonly_deny_rule_preservation_and_multi_employee_shared_rollout(tmp_path: Path) -> None:
    from atlas.employees.hire import HireValidationError, load_and_verify_hire

    # [P1] Readonly mode still allows safe reads, so removing ('repos/private', 'deny') MUST fail unless moved to denied_folders
    ro_with_deny = RoleTemplate(
        **{
            **_base_tpl().__dict__,
            "policy_mode": "readonly",
            "allowed_folders": ("repos",),
            "denied_folders": (),
            "path_rules": (("repos/private", "deny"),),
        }
    )
    ro_removed_deny = RoleTemplate(
        **{
            **ro_with_deny.__dict__,
            "template_version": "2",
            "path_rules": (),
        }
    )
    with pytest.raises(TemplateWideningError, match="deny|denied"):
        verify_template_narrowing(ro_with_deny, ro_removed_deny)

    normal_with_deny = RoleTemplate(
        **{
            **_base_tpl().__dict__,
            "policy_mode": "normal",
            "allowed_folders": ("repos",),
            "denied_folders": (),
            "path_rules": (("repos/private", "deny"),),
        }
    )
    with pytest.raises(TemplateWideningError, match="deny|denied"):
        verify_template_narrowing(normal_with_deny, ro_removed_deny)

    ro_moved_to_denied_folders = RoleTemplate(
        **{
            **ro_with_deny.__dict__,
            "template_version": "2",
            "path_rules": (),
            "denied_folders": ("repos/private",),
        }
    )
    verify_template_narrowing(ro_with_deny, ro_moved_to_denied_folders)

    # [P2] Two employees sharing one template and one shared/decisions.jsonl can BOTH roll v1 -> v2
    _, pub, keys_path, _, signer = _setup_signer(tmp_path)
    base_dir = tmp_path / "atlas_multi"
    shared_decisions = base_dir / "shared" / "decisions.jsonl"
    now = int(time.time())

    v1 = JUNO_PILOT_TEMPLATE
    v2 = RoleTemplate(
        **{
            **JUNO_PILOT_TEMPLATE.__dict__,
            "template_version": "2",
            "tool_allowlist": ("fs_list", "fs_read", "shell_run"),
        }
    )

    state_by_emp = {}
    for slug, eid in (("juno", "emp_juno_m1"), ("wren", "emp_wren_m2")):
        ectrl = base_dir / "employees" / slug / "control"
        ectrl.mkdir(parents=True, exist_ok=True)
        cfg = ectrl / "config.toml"
        c1 = compile_role_template(v1, employee=slug, employee_id=eid, base_dir=base_dir, output_path=cfg)
        hspec = HireSpec(
            employee=slug,
            employee_id=eid,
            role=v1.role,
            client="acme",
            owner="alice",
            listed_people=(12345,),
            targets=("acme/widget",),
            model=v1.model,
            model_price_usd=v1.model_price_usd,
            monthly_budget_usd=v1.monthly_budget_usd,
            tool_allowlist=v1.tool_allowlist,
            config_sha256=c1.config_sha256,
            role_pack_sha256="b" * 64,
            issued_at=now,
            valid_until=now + 86400 * 30,
        )
        sign_and_write_hire(
            control_dir=ectrl,
            decisions_path=ectrl / "decisions.jsonl",
            signer=signer,
            key_id=pub.key_id,
            spec=hspec,
            compiled_config_path=cfg,
        )
        state_by_emp[slug] = (eid, ectrl, cfg)

    # Roll v1 -> v2 to juno first, then to wren against same shared_decisions
    for idx, slug in enumerate(("juno", "wren"), start=1):
        eid, ectrl, cfg = state_by_emp[slug]
        c2 = apply_template_update(
            old_template=v1,
            new_template=v2,
            employee=slug,
            employee_id=eid,
            base_dir=base_dir,
            output_path=cfg,
            decisions_path=shared_decisions,
            signer=signer,
            key_id=pub.key_id,
            summary=f"Roll out v2 to {slug}",
            now=now + idx * 10,
        )
        verified = load_and_verify_hire(
            control_dir=ectrl,
            owner_keys_path=keys_path,
            config_path=cfg,
            template_decisions_path=shared_decisions,
            require_config_match=True,
            now=now + 50,
        )
        assert verified.effective_config_sha256 == c2.config_sha256
        assert verified.config_sha256_verified is True

    # Re-applying v1 -> v2 a second time to juno (stale previous_sha256) must still fail closed
    j_eid, _, j_cfg = state_by_emp["juno"]
    with pytest.raises(HireValidationError, match="previous_sha256|template_chain_mismatch"):
        apply_template_update(
            old_template=v1,
            new_template=v2,
            employee="juno",
            employee_id=j_eid,
            base_dir=base_dir,
            decisions_path=shared_decisions,
            signer=signer,
            key_id=pub.key_id,
            summary="Duplicate stale v1->v2 rollout for juno",
            now=now + 60,
        )


def test_compile_role_template_round_trips_supplementary_unicode_and_control_chars(tmp_path: Path) -> None:
    from atlas.employees.templates import _toml_key, _toml_value

    base_dir = tmp_path / "atlas_unicode"
    tpl = RoleTemplate(
        **{
            **JUNO_PILOT_TEMPLATE.__dict__,
            "description": "Launch 🚀 checklist",
            "allowed_folders": ("repos", "repos/🚀"),
            "path_rules": (("repos/🚀", "auto"),),
            "jobs": (
                TemplateJobSpec(
                    name="emoji_job",
                    cron="0 9 * * *",
                    instruction="Run 🚀 check",
                    enabled=True,
                ),
            ),
        }
    )
    out_cfg = base_dir / "employees" / "juno" / "control" / "config.toml"
    compiled = compile_role_template(
        tpl,
        employee="juno",
        employee_id="emp_juno_001",
        base_dir=base_dir,
        output_path=out_cfg,
    )
    assert "\\ud8" not in compiled.toml_text.lower()
    parsed = tomllib.loads(compiled.toml_text)
    assert parsed["jobs"][0]["instruction"] == "Run 🚀 check"
    emoji_path = str(base_dir / "employees" / "juno" / "work" / "repos" / "🚀")
    assert parsed["policy"]["paths"][emoji_path] == "auto"
    assert parsed["policy"]["allow_roots"] == [
        str(base_dir / "employees" / "juno" / "work" / "repos"),
        emoji_path,
    ]

    # DEL (0x7f) in direct TOML serializer must be escaped cleanly for TOML 1.0
    parsed_del = tomllib.loads(f"{_toml_key('k\x7f')} = {_toml_value('v\x7f')}\n")
    assert parsed_del["k\x7f"] == "v\x7f"

    # Lone Unicode surrogate fails closed cleanly
    with pytest.raises(TemplateCompilationError, match="surrogate"):
        _toml_value("bad-\ud800")


def test_symlink_folder_cannot_widen_access_in_compile_or_template_update(tmp_path: Path) -> None:
    base_dir = tmp_path / "atlas_sym"
    work_dir = base_dir / "employees" / "juno" / "work"
    (work_dir / "repos").mkdir(parents=True)
    (work_dir / "private").mkdir(parents=True)
    (work_dir / "repos" / "link").symlink_to(work_dir / "private")

    old_tpl = RoleTemplate(
        **{
            **JUNO_PILOT_TEMPLATE.__dict__,
            "allowed_folders": ("repos",),
        }
    )
    new_tpl = RoleTemplate(
        **{
            **JUNO_PILOT_TEMPLATE.__dict__,
            "template_version": "2",
            "allowed_folders": ("repos/link",),
        }
    )

    with pytest.raises(TemplateCompilationError, match="symlink"):
        compile_role_template(
            new_tpl,
            employee="juno",
            employee_id="emp_juno_sym",
            base_dir=base_dir,
        )

    with pytest.raises((TemplateCompilationError, TemplateWideningError)):
        apply_template_update(
            old_template=old_tpl,
            new_template=new_tpl,
            employee="juno",
            employee_id="emp_juno_sym",
            base_dir=base_dir,
        )

    # Symlinked work_dir itself must also fail closed
    base_dir2 = tmp_path / "atlas_sym2"
    emp_dir2 = base_dir2 / "employees" / "juno"
    emp_dir2.mkdir(parents=True)
    outside = tmp_path / "outside_target"
    outside.mkdir(parents=True)
    (emp_dir2 / "work").symlink_to(outside)
    with pytest.raises(TemplateCompilationError, match="symlink"):
        compile_role_template(
            old_tpl,
            employee="juno",
            employee_id="emp_juno_sym2",
            base_dir=base_dir2,
        )


def test_verify_template_narrowing_allows_bare_domain_to_narrower_wildcard() -> None:
    old = replace(JUNO_PILOT_TEMPLATE, allowed_hosts=("example.com",))
    verify_template_narrowing(old, replace(old, allowed_hosts=("*.api.example.com",)))
    verify_template_narrowing(old, replace(old, allowed_hosts=("*.example.com",)))

    # Widening cases must still fail closed
    with pytest.raises(TemplateWideningError):
        verify_template_narrowing(
            replace(JUNO_PILOT_TEMPLATE, allowed_hosts=("api.example.com",)),
            replace(JUNO_PILOT_TEMPLATE, allowed_hosts=("*.example.com",)),
        )
    with pytest.raises(TemplateWideningError):
        verify_template_narrowing(old, replace(old, allowed_hosts=("*.notexample.com",)))
    with pytest.raises(TemplateWideningError):
        verify_template_narrowing(
            replace(JUNO_PILOT_TEMPLATE, allowed_hosts=("10.0.0.1",)),
            replace(JUNO_PILOT_TEMPLATE, allowed_hosts=("*.10.0.0.1",)),
        )


def test_new_signed_hire_resets_template_change_config_linkage(tmp_path: Path) -> None:
    _, pub, keys_path, _, signer = _setup_signer(tmp_path)
    base_dir = tmp_path / "atlas_reset"
    emp_ctrl = base_dir / "employees" / "juno" / "control"
    emp_ctrl.mkdir(parents=True)
    emp_decisions = emp_ctrl / "decisions.jsonl"
    shared_decisions = base_dir / "control" / "template-decisions.jsonl"
    cfg_path = emp_ctrl / "config.toml"
    now = int(time.time())

    # Initial hire v1 ($25) -> narrow to v2 ($20)
    v1 = RoleTemplate(**{**JUNO_PILOT_TEMPLATE.__dict__, "template_version": "1", "monthly_budget_usd": Decimal("25.00")})
    v2 = RoleTemplate(**{**v1.__dict__, "template_version": "2", "monthly_budget_usd": Decimal("20.00")})
    c1 = compile_role_template(v1, employee="juno", employee_id="emp_juno_reset", base_dir=base_dir, output_path=cfg_path)
    sign_and_write_hire(
        control_dir=emp_ctrl,
        decisions_path=emp_decisions,
        signer=signer,
        key_id=pub.key_id,
        spec=HireSpec(
            employee="juno",
            employee_id="emp_juno_reset",
            role=v1.role,
            client="acme",
            owner="alice",
            listed_people=(12345,),
            targets=("acme/widget",),
            model=v1.model,
            model_price_usd=v1.model_price_usd,
            monthly_budget_usd=v1.monthly_budget_usd,
            tool_allowlist=v1.tool_allowlist,
            config_sha256=c1.config_sha256,
            role_pack_sha256="b" * 64,
            issued_at=now,
            valid_until=now + 86400 * 30,
        ),
        compiled_config_path=cfg_path,
    )
    c2 = apply_template_update(
        old_template=v1,
        new_template=v2,
        employee="juno",
        employee_id="emp_juno_reset",
        base_dir=base_dir,
        output_path=cfg_path,
        decisions_path=shared_decisions,
        signer=signer,
        key_id=pub.key_id,
        summary="Narrow v1 -> v2",
        now=now + 5,
    )
    assert c2.config_sha256 != c1.config_sha256

    # Second signed hire v3 ($35) resets baseline config_sha256
    v3 = RoleTemplate(**{**v1.__dict__, "template_version": "3", "monthly_budget_usd": Decimal("35.00")})
    c3 = compile_role_template(v3, employee="juno", employee_id="emp_juno_reset", base_dir=base_dir, output_path=cfg_path)
    sign_and_write_hire(
        control_dir=emp_ctrl,
        decisions_path=emp_decisions,
        signer=signer,
        key_id=pub.key_id,
        spec=HireSpec(
            employee="juno",
            employee_id="emp_juno_reset",
            role=v3.role,
            client="acme",
            owner="alice",
            listed_people=(12345,),
            targets=("acme/widget",),
            model=v3.model,
            model_price_usd=v3.model_price_usd,
            monthly_budget_usd=v3.monthly_budget_usd,
            tool_allowlist=v3.tool_allowlist,
            config_sha256=c3.config_sha256,
            role_pack_sha256="b" * 64,
            issued_at=now + 20,
            valid_until=now + 86400 * 30,
        ),
        compiled_config_path=cfg_path,
    )

    # Subsequent narrowing v3 -> v4 ($30) on same shared_decisions MUST succeed from v3 baseline
    v4 = RoleTemplate(**{**v3.__dict__, "template_version": "4", "monthly_budget_usd": Decimal("30.00")})
    c4 = apply_template_update(
        old_template=v3,
        new_template=v4,
        employee="juno",
        employee_id="emp_juno_reset",
        base_dir=base_dir,
        output_path=cfg_path,
        decisions_path=shared_decisions,
        signer=signer,
        key_id=pub.key_id,
        summary="Narrow v3 -> v4 after new signed hire",
        employee_decisions_path=emp_decisions,
        owner_keys_path=keys_path,
        now=now + 30,
    )
    loaded4 = load_and_verify_hire(
        control_dir=emp_ctrl,
        owner_keys_path=keys_path,
        config_path=cfg_path,
        template_decisions_path=shared_decisions,
        require_config_match=True,
        now=now + 35,
    )
    assert loaded4.effective_config_sha256 == c4.config_sha256
    assert loaded4.config_sha256_verified is True

    # Next narrowing v4 -> v5 ($25) continues cleanly from c4
    v5 = RoleTemplate(**{**v4.__dict__, "template_version": "5", "monthly_budget_usd": Decimal("25.00")})
    c5 = apply_template_update(
        old_template=v4,
        new_template=v5,
        employee="juno",
        employee_id="emp_juno_reset",
        base_dir=base_dir,
        output_path=cfg_path,
        decisions_path=shared_decisions,
        signer=signer,
        key_id=pub.key_id,
        summary="Narrow v4 -> v5",
        employee_decisions_path=emp_decisions,
        owner_keys_path=keys_path,
        now=now + 40,
    )
    loaded5 = load_and_verify_hire(
        control_dir=emp_ctrl,
        owner_keys_path=keys_path,
        config_path=cfg_path,
        template_decisions_path=shared_decisions,
        require_config_match=True,
        now=now + 45,
    )
    assert loaded5.effective_config_sha256 == c5.config_sha256

    # Replaying stale v3 -> v4 transition a second time MUST still fail closed
    with pytest.raises(HireValidationError, match="template_chain_mismatch|previous_"):
        apply_template_update(
            old_template=v3,
            new_template=v4,
            employee="juno",
            employee_id="emp_juno_reset",
            base_dir=base_dir,
            decisions_path=shared_decisions,
            signer=signer,
            key_id=pub.key_id,
            summary="Replay v3 -> v4 must fail",
            employee_decisions_path=emp_decisions,
            owner_keys_path=keys_path,
            now=now + 50,
        )


def test_employee_reset_on_shared_template_log_does_not_break_other_employee(tmp_path: Path) -> None:
    _, pub, keys_path, _, signer = _setup_signer(tmp_path)
    base_dir = tmp_path / "atlas_multi"
    shared_decisions = base_dir / "control" / "template-decisions.jsonl"
    now = int(time.time())

    v1 = RoleTemplate(**{**JUNO_PILOT_TEMPLATE.__dict__, "template_version": "1", "monthly_budget_usd": Decimal("25.00")})
    v2 = RoleTemplate(**{**v1.__dict__, "template_version": "2", "monthly_budget_usd": Decimal("20.00")})
    v2b = RoleTemplate(**{**v2.__dict__, "template_version": "2b", "monthly_budget_usd": Decimal("18.00")})
    v3 = RoleTemplate(**{**v1.__dict__, "template_version": "3", "monthly_budget_usd": Decimal("35.00")})
    v4 = RoleTemplate(**{**v3.__dict__, "template_version": "4", "monthly_budget_usd": Decimal("30.00")})

    emps = {}
    for slug, eid in (("juno", "emp_a"), ("wren", "emp_b")):
        ectrl = base_dir / "employees" / slug / "control"
        ectrl.mkdir(parents=True)
        cfg = ectrl / "config.toml"
        c1 = compile_role_template(v1, employee=slug, employee_id=eid, base_dir=base_dir, output_path=cfg)
        sign_and_write_hire(
            control_dir=ectrl,
            decisions_path=ectrl / "decisions.jsonl",
            signer=signer,
            key_id=pub.key_id,
            spec=HireSpec(
                employee=slug,
                employee_id=eid,
                role=v1.role,
                client="acme",
                owner="alice",
                listed_people=(12345,),
                targets=("acme/widget",),
                model=v1.model,
                model_price_usd=v1.model_price_usd,
                monthly_budget_usd=v1.monthly_budget_usd,
                tool_allowlist=v1.tool_allowlist,
                config_sha256=c1.config_sha256,
                role_pack_sha256="b" * 64,
                issued_at=now,
                valid_until=now + 86400 * 30,
            ),
            compiled_config_path=cfg,
        )
        emps[slug] = (eid, ectrl, cfg)

    # Both narrow v1 -> v2 on shared_decisions
    a_eid, a_ctrl, a_cfg = emps["juno"]
    b_eid, b_ctrl, b_cfg = emps["wren"]
    apply_template_update(
        old_template=v1,
        new_template=v2,
        employee="juno",
        employee_id=a_eid,
        base_dir=base_dir,
        output_path=a_cfg,
        decisions_path=shared_decisions,
        signer=signer,
        key_id=pub.key_id,
        summary="Narrow juno v1->v2",
        now=now + 5,
    )
    b_c2 = apply_template_update(
        old_template=v1,
        new_template=v2,
        employee="wren",
        employee_id=b_eid,
        base_dir=base_dir,
        output_path=b_cfg,
        decisions_path=shared_decisions,
        signer=signer,
        key_id=pub.key_id,
        summary="Narrow wren v1->v2",
        now=now + 6,
    )

    # Now juno receives a new signed hire v3 and narrows v3 -> v4 on shared_decisions
    a_c3 = compile_role_template(v3, employee="juno", employee_id=a_eid, base_dir=base_dir, output_path=a_cfg)
    sign_and_write_hire(
        control_dir=a_ctrl,
        decisions_path=a_ctrl / "decisions.jsonl",
        signer=signer,
        key_id=pub.key_id,
        spec=HireSpec(
            employee="juno",
            employee_id=a_eid,
            role=v3.role,
            client="acme",
            owner="alice",
            listed_people=(12345,),
            targets=("acme/widget",),
            model=v3.model,
            model_price_usd=v3.model_price_usd,
            monthly_budget_usd=v3.monthly_budget_usd,
            tool_allowlist=v3.tool_allowlist,
            config_sha256=a_c3.config_sha256,
            role_pack_sha256="b" * 64,
            issued_at=now + 20,
            valid_until=now + 86400 * 30,
        ),
        compiled_config_path=a_cfg,
    )
    apply_template_update(
        old_template=v3,
        new_template=v4,
        employee="juno",
        employee_id=a_eid,
        base_dir=base_dir,
        output_path=a_cfg,
        decisions_path=shared_decisions,
        signer=signer,
        key_id=pub.key_id,
        summary="Narrow juno v3->v4 after reset",
        employee_decisions_path=a_ctrl / "decisions.jsonl",
        owner_keys_path=keys_path,
        now=now + 30,
    )

    # Loading or updating UNRELATED wren MUST NOT break on juno's reset!
    loaded_b = load_and_verify_hire(
        control_dir=b_ctrl,
        owner_keys_path=keys_path,
        config_path=b_cfg,
        template_decisions_path=shared_decisions,
        require_config_match=True,
        now=now + 40,
    )
    assert loaded_b.effective_config_sha256 == b_c2.config_sha256

    b_c2b = apply_template_update(
        old_template=v2,
        new_template=v2b,
        employee="wren",
        employee_id=b_eid,
        base_dir=base_dir,
        output_path=b_cfg,
        decisions_path=shared_decisions,
        signer=signer,
        key_id=pub.key_id,
        summary="Narrow wren v2->v2b",
        employee_decisions_path=b_ctrl / "decisions.jsonl",
        owner_keys_path=keys_path,
        now=now + 45,
    )
    loaded_b2 = load_and_verify_hire(
        control_dir=b_ctrl,
        owner_keys_path=keys_path,
        config_path=b_cfg,
        template_decisions_path=shared_decisions,
        require_config_match=True,
        now=now + 50,
    )
    assert loaded_b2.effective_config_sha256 == b_c2b.config_sha256


def test_renewed_hire_restoring_previous_config_allows_subsequent_template_update(tmp_path: Path) -> None:
    _, pub, keys_path, _, signer = _setup_signer(tmp_path)
    base_dir = tmp_path / "atlas_epoch"
    emp_ctrl = base_dir / "employees" / "juno" / "control"
    emp_ctrl.mkdir(parents=True)
    emp_decisions = emp_ctrl / "decisions.jsonl"
    shared_decisions = base_dir / "control" / "template-decisions.jsonl"
    cfg_path = emp_ctrl / "config.toml"
    now = int(time.time())

    v1 = RoleTemplate(**{**JUNO_PILOT_TEMPLATE.__dict__, "template_version": "1", "monthly_budget_usd": Decimal("25.00")})
    v2 = RoleTemplate(**{**v1.__dict__, "template_version": "2", "monthly_budget_usd": Decimal("20.00")})
    v3 = RoleTemplate(**{**v1.__dict__, "template_version": "3", "monthly_budget_usd": Decimal("15.00")})

    # Epoch 0: hire with v1 (cfg_A), narrow to v2 (cfg_B)
    cfg_a = compile_role_template(v1, employee="juno", employee_id="emp_renew", base_dir=base_dir, output_path=cfg_path)
    spec_a = HireSpec(
        employee="juno",
        employee_id="emp_renew",
        role=v1.role,
        client="acme",
        owner="alice",
        listed_people=(12345,),
        targets=("acme/widget",),
        model=v1.model,
        model_price_usd=v1.model_price_usd,
        monthly_budget_usd=v1.monthly_budget_usd,
        tool_allowlist=v1.tool_allowlist,
        config_sha256=cfg_a.config_sha256,
        role_pack_sha256="b" * 64,
        issued_at=now,
        valid_until=now + 86400 * 30,
    )
    sign_and_write_hire(
        control_dir=emp_ctrl,
        decisions_path=emp_decisions,
        signer=signer,
        key_id=pub.key_id,
        spec=spec_a,
        compiled_config_path=cfg_path,
    )
    apply_template_update(
        old_template=v1,
        new_template=v2,
        employee="juno",
        employee_id="emp_renew",
        base_dir=base_dir,
        output_path=cfg_path,
        decisions_path=shared_decisions,
        signer=signer,
        key_id=pub.key_id,
        summary="Epoch 0 A->B",
        employee_decisions_path=emp_decisions,
        owner_keys_path=keys_path,
        now=now + 5,
    )

    # Epoch 1: renewed signed hire restores exact same config_sha256 = cfg_A!
    compile_role_template(v1, employee="juno", employee_id="emp_renew", base_dir=base_dir, output_path=cfg_path)
    sign_and_write_hire(
        control_dir=emp_ctrl,
        decisions_path=emp_decisions,
        signer=signer,
        key_id=pub.key_id,
        spec=replace(spec_a, issued_at=now + 20, valid_until=now + 86400 * 30),
        compiled_config_path=cfg_path,
    )

    # Epoch 1: narrowing A -> C MUST succeed even though cfg_A was consumed in Epoch 0
    cfg_c = apply_template_update(
        old_template=v1,
        new_template=v3,
        employee="juno",
        employee_id="emp_renew",
        base_dir=base_dir,
        output_path=cfg_path,
        decisions_path=shared_decisions,
        signer=signer,
        key_id=pub.key_id,
        summary="Epoch 1 A->C",
        employee_decisions_path=emp_decisions,
        owner_keys_path=keys_path,
        now=now + 30,
    )
    loaded = load_and_verify_hire(
        control_dir=emp_ctrl,
        owner_keys_path=keys_path,
        config_path=cfg_path,
        template_decisions_path=shared_decisions,
        require_config_match=True,
        now=now + 35,
    )
    assert loaded.effective_config_sha256 == cfg_c.config_sha256

    # Replaying A -> C inside the same Epoch 1 still fails closed
    with pytest.raises(HireValidationError, match="template_chain_mismatch|previous_"):
        apply_template_update(
            old_template=v1,
            new_template=v3,
            employee="juno",
            employee_id="emp_renew",
            base_dir=base_dir,
            decisions_path=shared_decisions,
            signer=signer,
            key_id=pub.key_id,
            summary="Replay A->C in epoch 1 must fail",
            employee_decisions_path=emp_decisions,
            owner_keys_path=keys_path,
            now=now + 40,
        )


def test_role_template_from_dict_preserves_explicit_empty_allowed_exec_paths() -> None:
    from atlas.employees.sandbox import EMPLOYEE_DEFAULT_PATH

    canon = JUNO_PILOT_TEMPLATE.to_canonical_dict()
    canon["allowed_exec_paths"] = []
    tpl_empty = role_template_from_dict(canon)
    assert tpl_empty.allowed_exec_paths == ()

    canon_omitted = dict(canon)
    del canon_omitted["allowed_exec_paths"]
    tpl_default = role_template_from_dict(canon_omitted)
    assert tpl_default.allowed_exec_paths == tuple(EMPLOYEE_DEFAULT_PATH.split(":"))

    canon_bad = dict(canon, allowed_exec_paths="/usr/bin")
    with pytest.raises(TemplateCompilationError, match="allowed_exec_paths"):
        role_template_from_dict(canon_bad)


def test_first_template_change_on_new_shared_log_validates_hire_baseline(tmp_path: Path) -> None:
    _, pub, keys_path, _, signer = _setup_signer(tmp_path)
    base_dir = tmp_path / "atlas_new_chain"
    emp_ctrl = base_dir / "employees" / "juno" / "control"
    emp_ctrl.mkdir(parents=True)
    emp_decisions = emp_ctrl / "decisions.jsonl"
    shared_decisions = base_dir / "control" / "brand-new-decisions.jsonl"
    cfg_path = emp_ctrl / "config.toml"
    now = int(time.time())

    v1 = RoleTemplate(**{**JUNO_PILOT_TEMPLATE.__dict__, "template_version": "1", "monthly_budget_usd": Decimal("25.00")})
    v_wrong = RoleTemplate(**{**v1.__dict__, "template_version": "1b", "monthly_budget_usd": Decimal("24.00")})
    v2 = RoleTemplate(**{**v1.__dict__, "template_version": "2", "monthly_budget_usd": Decimal("20.00")})
    c1 = compile_role_template(v1, employee="juno", employee_id="emp_first", base_dir=base_dir, output_path=cfg_path)
    sign_and_write_hire(
        control_dir=emp_ctrl,
        decisions_path=emp_decisions,
        signer=signer,
        key_id=pub.key_id,
        spec=HireSpec(
            employee="juno",
            employee_id="emp_first",
            role=v1.role,
            client="acme",
            owner="alice",
            listed_people=(12345,),
            targets=("acme/widget",),
            model=v1.model,
            model_price_usd=v1.model_price_usd,
            monthly_budget_usd=v1.monthly_budget_usd,
            tool_allowlist=v1.tool_allowlist,
            config_sha256=c1.config_sha256,
            role_pack_sha256="b" * 64,
            issued_at=now,
            valid_until=now + 86400 * 30,
        ),
        compiled_config_path=cfg_path,
    )

    # First template_change on non-existent shared_decisions with wrong baseline MUST fail BEFORE creating file
    assert not shared_decisions.exists()
    with pytest.raises(HireValidationError) as exc_init:
        apply_template_update(
            old_template=v_wrong,
            new_template=v2,
            employee="juno",
            employee_id="emp_first",
            base_dir=base_dir,
            output_path=None,
            decisions_path=shared_decisions,
            signer=signer,
            key_id=pub.key_id,
            summary="Bad initial baseline must not create chain",
            employee_decisions_path=emp_decisions,
            owner_keys_path=keys_path,
            now=now + 5,
        )
    assert exc_init.value.code == "template_chain_mismatch"
    assert not shared_decisions.exists()

    # Valid initial transition from v1 -> v2 creates and verifies cleanly
    c2 = apply_template_update(
        old_template=v1,
        new_template=v2,
        employee="juno",
        employee_id="emp_first",
        base_dir=base_dir,
        output_path=cfg_path,
        decisions_path=shared_decisions,
        signer=signer,
        key_id=pub.key_id,
        summary="Valid initial narrowing v1 -> v2",
        employee_decisions_path=emp_decisions,
        owner_keys_path=keys_path,
        now=now + 10,
    )
    loaded = load_and_verify_hire(
        control_dir=emp_ctrl,
        owner_keys_path=keys_path,
        config_path=cfg_path,
        template_decisions_path=shared_decisions,
        require_config_match=True,
        now=now + 15,
    )
    assert loaded.effective_config_sha256 == c2.config_sha256


def test_same_second_template_update_and_renewed_hire_disambiguated_by_hire_seq(tmp_path: Path) -> None:
    _, pub, keys_path, _, signer = _setup_signer(tmp_path)
    base_dir = tmp_path / "atlas_same_sec"
    emp_ctrl = base_dir / "employees" / "juno" / "control"
    emp_ctrl.mkdir(parents=True)
    emp_decisions = emp_ctrl / "decisions.jsonl"
    shared_decisions = base_dir / "control" / "template-decisions.jsonl"
    cfg_path = emp_ctrl / "config.toml"
    ts = int(time.time())

    v1 = RoleTemplate(**{**JUNO_PILOT_TEMPLATE.__dict__, "template_version": "1", "monthly_budget_usd": Decimal("25.00")})
    v2 = RoleTemplate(**{**v1.__dict__, "template_version": "2", "monthly_budget_usd": Decimal("20.00")})
    v3 = RoleTemplate(**{**v1.__dict__, "template_version": "3", "monthly_budget_usd": Decimal("35.00")})
    v4 = RoleTemplate(**{**v3.__dict__, "template_version": "4", "monthly_budget_usd": Decimal("30.00")})

    # Hire 1 (seq=1) and narrowing v1 -> v2 BOTH happen at exact timestamp `ts`
    c1 = compile_role_template(v1, employee="juno", employee_id="emp_same_sec", base_dir=base_dir, output_path=cfg_path)
    sign_and_write_hire(
        control_dir=emp_ctrl,
        decisions_path=emp_decisions,
        signer=signer,
        key_id=pub.key_id,
        spec=HireSpec(
            employee="juno",
            employee_id="emp_same_sec",
            role=v1.role,
            client="acme",
            owner="alice",
            listed_people=(12345,),
            targets=("acme/widget",),
            model=v1.model,
            model_price_usd=v1.model_price_usd,
            monthly_budget_usd=v1.monthly_budget_usd,
            tool_allowlist=v1.tool_allowlist,
            config_sha256=c1.config_sha256,
            role_pack_sha256="b" * 64,
            issued_at=ts,
            valid_until=ts + 86400 * 30,
        ),
        compiled_config_path=cfg_path,
    )
    apply_template_update(
        old_template=v1,
        new_template=v2,
        employee="juno",
        employee_id="emp_same_sec",
        base_dir=base_dir,
        output_path=cfg_path,
        decisions_path=shared_decisions,
        signer=signer,
        key_id=pub.key_id,
        summary="Epoch 1 narrow at ts",
        employee_decisions_path=emp_decisions,
        owner_keys_path=keys_path,
        now=ts,
    )

    # Renewed Hire 2 (seq=2) ALSO signed at the EXACT same second `ts`!
    c3 = compile_role_template(v3, employee="juno", employee_id="emp_same_sec", base_dir=base_dir, output_path=cfg_path)
    sign_and_write_hire(
        control_dir=emp_ctrl,
        decisions_path=emp_decisions,
        signer=signer,
        key_id=pub.key_id,
        spec=HireSpec(
            employee="juno",
            employee_id="emp_same_sec",
            role=v3.role,
            client="acme",
            owner="alice",
            listed_people=(12345,),
            targets=("acme/widget",),
            model=v3.model,
            model_price_usd=v3.model_price_usd,
            monthly_budget_usd=v3.monthly_budget_usd,
            tool_allowlist=v3.tool_allowlist,
            config_sha256=c3.config_sha256,
            role_pack_sha256="b" * 64,
            issued_at=ts,
            valid_until=ts + 86400 * 30,
        ),
        compiled_config_path=cfg_path,
    )
    loaded_h2 = load_and_verify_hire(
        control_dir=emp_ctrl,
        owner_keys_path=keys_path,
        config_path=cfg_path,
        template_decisions_path=shared_decisions,
        require_config_match=True,
        now=ts,
    )
    assert loaded_h2.effective_config_sha256 == c3.config_sha256

    # Subsequent narrowing v3 -> v4 STILL in exact same second `ts` succeeds cleanly
    c4 = apply_template_update(
        old_template=v3,
        new_template=v4,
        employee="juno",
        employee_id="emp_same_sec",
        base_dir=base_dir,
        output_path=cfg_path,
        decisions_path=shared_decisions,
        signer=signer,
        key_id=pub.key_id,
        summary="Epoch 2 narrow at ts",
        employee_decisions_path=emp_decisions,
        owner_keys_path=keys_path,
        now=ts,
    )
    loaded_h2_narrow = load_and_verify_hire(
        control_dir=emp_ctrl,
        owner_keys_path=keys_path,
        config_path=cfg_path,
        template_decisions_path=shared_decisions,
        require_config_match=True,
        now=ts,
    )
    assert loaded_h2_narrow.effective_config_sha256 == c4.config_sha256

    t_envs = load_and_verify_template_changes(
        decisions_path=shared_decisions,
        owner_keys_path=keys_path,
        target_employee_id="emp_same_sec",
        now=ts,
    )
    assert [e["payload"].get("target_hire_seq") for e in t_envs] == [1, 2]
