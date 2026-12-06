"""Failing-first tests for Phase E3c Deliverable 2: role templates & settings compiler."""
from __future__ import annotations

import hashlib
import os
import time
import tomllib
from decimal import Decimal
from pathlib import Path

import pytest

from atlas.config import Settings
from atlas.employees.hire import (
    HireSpec,
    ModelPriceSpec,
    TemplateChangeSpec,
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

    budget_only_tpl = RoleTemplate(
        **{**old.__dict__, "template_version": "2", "monthly_budget_usd": Decimal("35.00")}
    )
    compiled_widened = apply_template_update(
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
