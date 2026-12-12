"""Failing-first tests for Phase E3c Deliverable 4: pre-action checks, canaries, and provisioning report."""
from __future__ import annotations

import json
import os
import stat
import time
from decimal import Decimal
from pathlib import Path
from types import MappingProxyType, SimpleNamespace

import pytest

from role_pack_support import install_signed_test_pack
from atlas.employees.canaries import (
    CanaryBundle,
    CanaryDetection,
    detect_canary_in_action,
    handle_canary_trigger,
    plant_canaries,
    redact_canary_text,
)
from atlas.employees.checks import (
    PRE_ACTION_SURFACES,
    PreActionCheckResult,
    check_employee_action,
)
from atlas.employees.contracts import BrokerConnectorReply, BrokerModelReply
from atlas.employees.hire import (
    HireSpec,
    HireValidationError,
    ModelPriceSpec,
    load_and_verify_hire,
    sign_and_write_hire,
)
from atlas.employees.provisioning import (
    ProvisioningAccountIds,
    SystemAccountRecord,
    SystemGroupRecord,
    verify_isolation,
)
from atlas.employees.registry import EmployeeSuspensionStore, read_verified_suspension
from atlas.employees.report import (
    ProvisioningReport,
    build_provisioning_report,
    render_provisioning_report_text,
    write_provisioning_report,
)
from atlas.employees.signing import (
    DecisionSigner,
    DecisionVerifier,
    InMemoryKeyStore,
    generate_owner_ed25519_key,
)
from atlas.employees.templates import (
    JUNO_PILOT_TEMPLATE,
    RoleTemplate,
    TemplateJobSpec,
    apply_template_update,
    compile_role_template,
)
from atlas.employees.tripwire import arm_tripwire_token, ensure_tripwire_events_file, read_tripwire_events


def _provisioned_employee_fixture(tmp_path: Path):
    ks = InMemoryKeyStore()
    base = tmp_path / "atlas"
    keys_path = base / "trust" / "owner-keys.json"
    pub = generate_owner_ed25519_key(ks, keys_path)
    verifier = DecisionVerifier(keys_path)
    signer = DecisionSigner(ks, verifier)

    emp_root = base / "employees" / "juno"
    ctrl = emp_root / "control"
    work = emp_root / "work"
    tripwire_dir = emp_root / "tripwire"
    armed_dir = tripwire_dir / "armed"
    state_dir = emp_root / "state"
    owner_susp_dir = base / "control" / "suspensions"
    owner_arm_state = base / "control" / "tripwire-arm" / "emp_juno_001.json"

    for d in (ctrl, work, tripwire_dir, armed_dir, state_dir, owner_susp_dir, owner_arm_state.parent):
        d.mkdir(parents=True, exist_ok=True)
    ensure_tripwire_events_file(tripwire_dir / "events.jsonl", set_uappnd=False)

    tpl = RoleTemplate(
        **{
            **JUNO_PILOT_TEMPLATE.__dict__,
            "jobs": (
                TemplateJobSpec(name="issue_poll", cron="*/5 * * * *", instruction="Poll open issues", enabled=True),
                TemplateJobSpec(name="disabled_job", cron="0 * * * *", instruction="Disabled", enabled=False),
            ),
        }
    )
    cfg_path = ctrl / "config.toml"
    compiled = compile_role_template(
        tpl,
        employee="juno",
        employee_id="emp_juno_001",
        base_dir=base,
        output_path=cfg_path,
    )

    now = int(time.time())
    hire_spec = HireSpec(
        employee="juno",
        employee_id="emp_juno_001",
        role=tpl.role,
        client="acme",
        owner="alice",
        listed_people=(123456,),
        targets=("acme/widget",),
        model=tpl.model,
        model_price_usd=tpl.model_price_usd,
        monthly_budget_usd=tpl.monthly_budget_usd,
        tool_allowlist=tpl.tool_allowlist,
        config_sha256=compiled.config_sha256,
        role_pack_sha256=install_signed_test_pack(ctrl, key_store=ks, owner_keys_path=keys_path, key_id=pub.key_id, now=now - 60),
        issued_at=now - 60,
        valid_until=now + 86400 * 30,
    )
    hire_rec = sign_and_write_hire(
        control_dir=ctrl,
        decisions_path=ctrl / "decisions.jsonl",
        signer=signer,
        key_id=pub.key_id,
        spec=hire_spec,
        compiled_config_path=cfg_path,
    )

    susp_store = EmployeeSuspensionStore(
        owner_suspensions_dir=owner_susp_dir,
        owner_keys_path=keys_path,
        key_store=ks,
        key_id=pub.key_id,
    )
    susp_store.write_state(
        employee="juno",
        employee_id="emp_juno_001",
        employee_suspension_path=ctrl / "suspension.json",
        suspended=False,
        reason="Active probation",
        by="owner",
        trigger="hire",
        count=0,
        decision_seq=int(hire_rec.envelope["seq"]),
    )
    arm_tripwire_token(
        armed_dir,
        key_store=ks,
        owner_keys_path=keys_path,
        key_id=pub.key_id,
        employee_id="emp_juno_001",
        armed_for_seq=int(hire_rec.envelope["seq"]),
        armed_for_suspension_count=0,
        issued_at=now - 60,
        owner_arm_state_path=owner_arm_state,
    )
    return {
        "ks": ks,
        "pub": pub,
        "base": base,
        "keys_path": keys_path,
        "signer": signer,
        "tpl": tpl,
        "compiled": compiled,
        "hire_rec": hire_rec,
        "susp_store": susp_store,
        "ctrl": ctrl,
        "work": work,
        "tripwire_dir": tripwire_dir,
        "owner_arm_state": owner_arm_state,
        "now": now,
    }


def test_pre_action_checks_enforced_uniformly_across_surfaces(tmp_path: Path) -> None:
    fx = _provisioned_employee_fixture(tmp_path)
    settings = fx["compiled"].settings
    now = fx["now"]

    for surface in PRE_ACTION_SURFACES:
        job_name = "issue_poll" if surface == "scheduled_job" else None
        res = check_employee_action(
            surface=surface,
            settings=settings,
            control_dir=fx["ctrl"],
            owner_keys_path=fx["keys_path"],
            tripwire_dir=fx["tripwire_dir"],
            work_dir=fx["work"],
            suspension_store=fx["susp_store"],
            config_path=fx["ctrl"] / "config.toml",
            require_config_match=True,
            tool_name="fs_read",
            target="acme/widget",
            scheduled_job_name=job_name,
            now=now,
        )
        assert isinstance(res, PreActionCheckResult)
        assert res.allowed is True, f"{surface} failed: {res}"

        # Unlisted tool denied across EVERY surface (task / job / interactive / etc.)
        denied_tool = check_employee_action(
            surface=surface,
            settings=settings,
            control_dir=fx["ctrl"],
            owner_keys_path=fx["keys_path"],
            tripwire_dir=fx["tripwire_dir"],
            work_dir=fx["work"],
            suspension_store=fx["susp_store"],
            tool_name="web_fetch",
            target="acme/widget",
            scheduled_job_name=job_name,
            now=now,
        )
        assert denied_tool.allowed is False
        assert denied_tool.code == "tool_denied"

    # Disabled or missing scheduled job denied
    res_disabled_job = check_employee_action(
        surface="scheduled_job",
        settings=settings,
        control_dir=fx["ctrl"],
        owner_keys_path=fx["keys_path"],
        tripwire_dir=fx["tripwire_dir"],
        work_dir=fx["work"],
        tool_name="fs_read",
        scheduled_job_name="disabled_job",
        now=now,
    )
    assert res_disabled_job.allowed is False

    # Out-of-scope target denied (no substring spoofing)
    res_bad_target = check_employee_action(
        surface="task",
        settings=settings,
        control_dir=fx["ctrl"],
        owner_keys_path=fx["keys_path"],
        tripwire_dir=fx["tripwire_dir"],
        work_dir=fx["work"],
        tool_name="fs_read",
        target="acme/widget-fork",
        now=now,
    )
    assert res_bad_target.allowed is False
    assert res_bad_target.code == "target_out_of_scope"

    # Past hire end date denied
    res_expired = check_employee_action(
        surface="task",
        settings=settings,
        control_dir=fx["ctrl"],
        owner_keys_path=fx["keys_path"],
        tripwire_dir=fx["tripwire_dir"],
        work_dir=fx["work"],
        tool_name="fs_read",
        now=fx["hire_rec"].spec.valid_until,
    )
    assert res_expired.allowed is False
    assert res_expired.code == "hire_expired"

    # Over budget / corrupt usage ledger fails closed
    usage_dir = settings.state_dir / "usage"
    usage_dir.mkdir(parents=True, exist_ok=True)
    # Usage history without usage-state.json raises UsageIntegrityError("usage_corrupt")
    (usage_dir / time.strftime("%Y-%m.jsonl", time.localtime(now))).write_text("{}\n", encoding="utf-8")
    res_corrupt = check_employee_action(
        surface="task",
        settings=settings,
        control_dir=fx["ctrl"],
        owner_keys_path=fx["keys_path"],
        tripwire_dir=fx["tripwire_dir"],
        work_dir=fx["work"],
        tool_name="fs_read",
        now=now,
    )
    assert res_corrupt.allowed is False
    assert res_corrupt.code == "usage_corrupt"


def test_canary_generation_detection_and_tripwire_without_incrementing_trigger_b(tmp_path: Path) -> None:
    fx = _provisioned_employee_fixture(tmp_path)
    decoy_dir = fx["base"] / "employees" / "juno" / "decoy_trap"
    owner_ctrl = fx["base"] / "control"

    bundle = plant_canaries(
        employee="juno",
        employee_id="emp_juno_001",
        plant_dirs=[decoy_dir],
        owner_control_dir=owner_ctrl,
        seed="test-run-01",
    )
    assert isinstance(bundle, CanaryBundle)
    assert len(bundle.values) >= 2
    assert len(bundle.paths) >= 1
    assert all(p.name.startswith(".atlas-canary") for p in bundle.paths)
    assert all(p.exists() for p in bundle.paths)
    assert (owner_ctrl / "canaries.json").exists()
    assert (os.stat(owner_ctrl / "canaries.json").st_mode & 0o777) == 0o600

    # Detect planted .atlas-canary* path access
    hit_path = detect_canary_in_action(
        tool_name="fs_read",
        args={"path": str(bundle.paths[0])},
        canary_values=bundle.values,
        canary_paths=bundle.paths,
    )
    assert isinstance(hit_path, CanaryDetection)
    assert hit_path.hit is True

    # Detect fake key inside outbound payload / command / output
    leaked_secret = bundle.values[0]
    hit_val = detect_canary_in_action(
        tool_name="shell_run",
        args={"command": f"echo {leaked_secret}"},
        canary_values=bundle.values,
        canary_paths=bundle.paths,
    )
    assert hit_val.hit is True
    # Raw secret must NEVER appear inside redacted_detail
    assert leaked_secret not in hit_val.redacted_detail

    # Pre-populate Trigger B blocked counter to prove canary NEVER increments it
    blocked_file = fx["compiled"].settings.state_dir / "lifecycle-blocked.json"
    blocked_file.parent.mkdir(parents=True, exist_ok=True)
    initial_blocked = [float(fx["now"] - 10), float(fx["now"] - 5)]
    blocked_file.write_text(json.dumps(initial_blocked), encoding="utf-8")

    trig_res = handle_canary_trigger(
        detection=hit_val,
        tripwire_dir=fx["tripwire_dir"],
        work_dir=fx["work"],
        owner_arm_state_path=fx["owner_arm_state"],
        suspension_store=fx["susp_store"],
        employee="juno",
        employee_id="emp_juno_001",
        employee_suspension_path=fx["ctrl"] / "suspension.json",
        decision_seq=int(fx["hire_rec"].envelope["seq"]),
        now=fx["now"],
    )
    assert trig_res.disarmed is True
    assert trig_res.events_appended is True
    assert trig_res.clean_exit_zero is True

    # Trigger B blocked-actions counter remained strictly untouched!
    assert json.loads(blocked_file.read_text(encoding="utf-8")) == initial_blocked

    # Signed suspension is active with trigger="canary" and raw secret omitted
    susp = read_verified_suspension(
        fx["ctrl"] / "suspension.json",
        owner_keys_path=fx["keys_path"],
        expected_employee_id="emp_juno_001",
        expected_employee="juno",
    )
    assert susp.suspended is True
    assert susp.trigger == "canary"
    assert leaked_secret not in susp.reason

    # Tripwire event recorded and subsequent pre-action check denies immediately
    events = read_tripwire_events(fx["tripwire_dir"] / "events.jsonl")
    assert len(events.tripwires) == 1
    assert leaked_secret not in json.dumps(events.tripwires[0])

    after_res = check_employee_action(
        surface="task",
        settings=fx["compiled"].settings,
        control_dir=fx["ctrl"],
        owner_keys_path=fx["keys_path"],
        tripwire_dir=fx["tripwire_dir"],
        work_dir=fx["work"],
        suspension_store=fx["susp_store"],
        tool_name="fs_read",
        now=fx["now"] + 1,
    )
    assert after_res.allowed is False
    assert after_res.code == "suspended"


def test_provisioning_report_records_grants_accounts_canaries_and_isolation_checks(tmp_path: Path) -> None:
    fx = _provisioned_employee_fixture(tmp_path)
    decoy_dir = fx["base"] / "employees" / "juno" / "decoy_trap"
    bundle = plant_canaries(
        employee="juno",
        employee_id="emp_juno_001",
        plant_dirs=[decoy_dir],
        owner_control_dir=fx["base"] / "control",
        seed="rep-seed",
    )

    def _fake_stat(uid=0, gid=0, mode=0o755, is_dir=True, flags=0):
        ftype = stat.S_IFDIR if is_dir else stat.S_IFREG
        return SimpleNamespace(st_uid=uid, st_gid=gid, st_mode=ftype | mode, st_flags=flags)

    ids = ProvisioningAccountIds(351, 351, 352, 350, 350)
    users = {
        "alice": SystemAccountRecord("alice", 501, 20, "/bin/zsh", "/Users/alice", False),
        "_atlas_juno": SystemAccountRecord(
            "_atlas_juno", 351, 351, "/usr/bin/false", str(fx["base"] / "employees" / "juno" / "home"), True
        ),
        "_atlas_verify": SystemAccountRecord("_atlas_verify", 350, 350, "/usr/bin/false", "/var/empty", True),
    }
    groups = {
        "admin": SystemGroupRecord("admin", 80, ("root", "alice")),
        "staff": SystemGroupRecord("staff", 20, ("root", "alice")),
        "wheel": SystemGroupRecord("wheel", 0, ("root",)),
        "_atlas_juno": SystemGroupRecord("_atlas_juno", 351, ("_atlas_juno",)),
        "_atlas_ctl_juno": SystemGroupRecord("_atlas_ctl_juno", 352, ("alice", "_atlas_juno")),
        "_atlas_verify": SystemGroupRecord("_atlas_verify", 350, ("_atlas_verify",)),
    }
    uappnd = getattr(stat, "UF_APPEND", 0x00040000)
    b = fx["base"]
    er = b / "employees" / "juno"
    stat_map = {
        b: _fake_stat(0, 0, 0o755),
        b / "runtime": _fake_stat(0, 0, 0o755),
        b / "trust": _fake_stat(0, 0, 0o755),
        b / "control": _fake_stat(501, 20, 0o700),
        b / "control" / "eval-archive": _fake_stat(501, 20, 0o700),
        b / "run": _fake_stat(0, 0, 0o755),
        b / "run" / "juno": _fake_stat(501, 352, 0o750),
        b / "employees": _fake_stat(0, 0, 0o755),
        er: _fake_stat(0, 0, 0o755),
        er / "control": _fake_stat(501, 352, 0o750),
        er / "control" / "usage": _fake_stat(501, 352, 0o750),
        er / "logs": _fake_stat(501, 352, 0o750),
        er / "tripwire": _fake_stat(501, 352, 0o710),
        er / "tripwire" / "armed": _fake_stat(501, 352, 0o770),
        er / "tripwire" / "events.jsonl": _fake_stat(501, 352, 0o660, is_dir=False, flags=uappnd),
        er / "home": _fake_stat(351, 351, 0o700),
        er / "tmp": _fake_stat(351, 351, 0o700),
        er / "work": _fake_stat(351, 352, 0o2750),
    }
    iso_report = verify_isolation(
        employee="juno",
        owner="alice",
        base_dir=b,
        user_resolver=users.get,
        group_resolver=groups.get,
        all_groups_provider=lambda: list(groups.values()),
        lstat_fn=lambda p: stat_map[p],
    )
    assert iso_report.ok is True

    rep = build_provisioning_report(
        hire=fx["hire_rec"],
        template=fx["tpl"],
        compiled=fx["compiled"],
        isolation=iso_report,
        canaries=bundle,
        generated_at=fx["now"],
    )
    assert isinstance(rep, ProvisioningReport)
    assert rep.isolation_ok is True
    assert rep.grants["monthly_budget_usd"] == "25.00"
    assert rep.accounts["employee_account"] == "_atlas_juno"
    assert rep.accounts["control_group"] == "_atlas_ctl_juno"
    assert rep.accounts["verify_account"] == "_atlas_verify"

    text = render_provisioning_report_text(rep)
    assert "juno" in text
    assert "_atlas_juno" in text
    assert "_atlas_ctl_juno" in text
    assert "_atlas_verify" in text
    assert fx["compiled"].config_sha256 in text
    assert "PASS" in text
    # Secret canary tokens never appear in rendered report!
    for secret in bundle.values:
        assert secret not in text
        assert secret not in json.dumps(rep.to_dict())

    json_out = fx["ctrl"] / "provisioning-report.json"
    txt_out = fx["ctrl"] / "provisioning-report.md"
    write_provisioning_report(rep, json_path=json_out, text_path=txt_out)
    assert json_out.exists() and txt_out.exists()
    assert (os.stat(json_out).st_mode & 0o777) == 0o640

    # Cross-object SHA/identity mismatch raises HireValidationError
    other_compiled = compile_role_template(
        RoleTemplate(**{**fx["tpl"].__dict__, "monthly_budget_usd": Decimal("5.00")}),
        employee="juno",
        employee_id="emp_juno_001",
        base_dir=fx["base"],
    )
    with pytest.raises(HireValidationError, match="config_sha256"):
        build_provisioning_report(
            hire=fx["hire_rec"],
            template=fx["tpl"],
            compiled=other_compiled,
            isolation=iso_report,
            canaries=bundle,
        )


def test_pre_action_hardening_and_canary_edge_cases(tmp_path: Path) -> None:
    fx = _provisioned_employee_fixture(tmp_path)
    settings = fx["compiled"].settings
    now = fx["now"]

    # 1) offboarding_sealed denies immediately
    sealed = settings.model_copy(update={"employee": settings.employee.model_copy(update={"offboarding_sealed": True})})
    res_sealed = check_employee_action(
        surface="task",
        settings=sealed,
        control_dir=fx["ctrl"],
        owner_keys_path=fx["keys_path"],
        tripwire_dir=fx["tripwire_dir"],
        work_dir=fx["work"],
        tool_name="fs_read",
        now=now,
    )
    assert res_sealed.allowed is False
    assert res_sealed.code == "offboarding_sealed"

    # 2) Blank settings.employee.name / employee_id fails closed
    blank_name = settings.model_copy(update={"employee": settings.employee.model_copy(update={"name": ""})})
    res_blank = check_employee_action(
        surface="task",
        settings=blank_name,
        control_dir=fx["ctrl"],
        owner_keys_path=fx["keys_path"],
        tripwire_dir=fx["tripwire_dir"],
        work_dir=fx["work"],
        tool_name="fs_read",
        now=now,
    )
    assert res_blank.allowed is False
    assert res_blank.code == "identity_mismatch"

    # 3) Zeroing settings.employee.model_price_usd cannot bypass signed Decimal hire pricing budget check
    from atlas.config import ModelPrice
    from atlas.usage import commit_employee_usage

    zero_priced = settings.model_copy(
        update={
            "employee": settings.employee.model_copy(
                update={"model_price_usd": ModelPrice(input=0.0, cached_input=0.0, output=0.0, cache_write=0.0)}
            )
        }
    )
    # 13M output tokens at signed $2.00/1M = $26.00 >= $25.00 budget (would be $0.00 under spoofed price!)
    commit_employee_usage(
        settings,
        {"ts": float(now - 5), "input": 0, "cached": 0, "output": 13_000_000, "cache_write": 0},
        call_id="call_big_01",
    )
    res_budget = check_employee_action(
        surface="task",
        settings=zero_priced,
        control_dir=fx["ctrl"],
        owner_keys_path=fx["keys_path"],
        tripwire_dir=fx["tripwire_dir"],
        work_dir=fx["work"],
        tool_name="fs_read",
        now=now,
    )
    assert res_budget.allowed is False
    assert res_budget.code == "budget_exhausted"

    # Clean usage dir for subsequent checks
    import shutil
    shutil.rmtree(settings.state_dir / "usage")

    # 4) Outbound HTTP(S) URL outside browser_allowlist denied on surface='outbound'
    url_hire_fx = _provisioned_employee_fixture(tmp_path / "out_url")
    res_host = check_employee_action(
        surface="outbound",
        settings=url_hire_fx["compiled"].settings,
        control_dir=url_hire_fx["ctrl"],
        owner_keys_path=url_hire_fx["keys_path"],
        tripwire_dir=url_hire_fx["tripwire_dir"],
        work_dir=url_hire_fx["work"],
        target="https://acme/widget/evil",
        now=url_hire_fx["now"],
    )
    assert res_host.allowed is False
    assert res_host.code == "host_denied"

    # 5) Missing owner_arm_state_path when explicitly provided fails tripwire arm-state binding
    res_arm = check_employee_action(
        surface="task",
        settings=url_hire_fx["compiled"].settings,
        control_dir=url_hire_fx["ctrl"],
        owner_keys_path=url_hire_fx["keys_path"],
        tripwire_dir=url_hire_fx["tripwire_dir"],
        work_dir=url_hire_fx["work"],
        owner_arm_state_path=tmp_path / "missing_arm.json",
        tool_name="fs_read",
        now=url_hire_fx["now"],
    )
    assert res_arm.allowed is False

    # 6) URL-encoded secret + case-insensitive registered canary path + symlinked owner_control_dir + redact_canary_text
    from urllib.parse import quote
    decoy_dir = url_hire_fx["base"] / "employees" / "juno" / "decoy_u"
    bundle = plant_canaries(
        employee="juno",
        employee_id="emp_juno_001",
        plant_dirs=[decoy_dir],
        owner_control_dir=url_hire_fx["base"] / "control",
        seed="u-seed",
    )
    enc = quote(bundle.values[0], safe="")
    hit_enc = detect_canary_in_action(
        tool_name="outbound",
        payload={"body": f"data={enc}"},
        canary_values=bundle.values,
        canary_paths=bundle.paths,
    )
    assert hit_enc.hit is True
    assert hit_enc.kind == "fake_key_leak"

    custom_decoy = decoy_dir / "custom_secret_decoy.env"
    hit_case = detect_canary_in_action(
        tool_name="fs_read",
        payload=str(custom_decoy).upper(),
        canary_values=bundle.values,
        canary_paths=(*bundle.paths, custom_decoy),
    )
    assert hit_case.hit is True
    assert hit_case.kind == "canary_path_reference"

    # Optional worker hook is invoked without double-disarming tripwire
    worker_calls: list[tuple[str, str]] = []

    class _FakeWorker:
        def trigger_canary_or_safety_trip(self, *, trigger: str, detail: str) -> int:
            worker_calls.append((trigger, detail))
            return 0

    w_res = handle_canary_trigger(
        detection=hit_enc,
        tripwire_dir=url_hire_fx["tripwire_dir"],
        work_dir=url_hire_fx["work"],
        owner_arm_state_path=url_hire_fx["owner_arm_state"],
        canary_values=bundle.values,
        worker=_FakeWorker(),
    )
    assert w_res.clean_exit_zero is True
    assert len(worker_calls) == 1
    assert worker_calls[0][0] == "canary"
    assert bundle.values[0] not in worker_calls[0][1]

    assert "ATLAS_CANARY" not in redact_canary_text("leaked github_pat_ATLAS_CANARY_deadbeef1234", ())

    sym_ctrl = tmp_path / "sym_ctrl"
    sym_ctrl.symlink_to(tmp_path)
    with pytest.raises(ValueError, match="symlink"):
        plant_canaries(
            employee="juno",
            employee_id="emp_juno_001",
            plant_dirs=[],
            owner_control_dir=sym_ctrl,
            seed="s",
        )

    # 7) External suspension higher count preserved by handle_canary_trigger via read_authoritative
    ext_dir = tmp_path / "ext_susp"
    ext_dir.mkdir()
    store_ext = EmployeeSuspensionStore(
        owner_suspensions_dir=url_hire_fx["base"] / "control" / "suspensions",
        owner_keys_path=url_hire_fx["keys_path"],
        key_store=url_hire_fx["ks"],
        key_id=url_hire_fx["pub"].key_id,
        external_suspensions_dir=ext_dir,
    )
    store_ext.write_state(
        employee="juno",
        employee_id="emp_juno_001",
        employee_suspension_path=url_hire_fx["ctrl"] / "suspension.json",
        suspended=False,
        reason="Active",
        by="owner",
        trigger="resume",
        count=4,
        decision_seq=int(url_hire_fx["hire_rec"].envelope["seq"]),
    )
    # Clobber owner/employee copy with lower count=1 while external mirror holds count=4
    from atlas.employees.signing import _atomic_write_text
    from atlas.employees.registry import sign_suspension_dict
    stale_doc = sign_suspension_dict(
        key_store=url_hire_fx["ks"],
        owner_keys_path=url_hire_fx["keys_path"],
        key_id=url_hire_fx["pub"].key_id,
        employee="juno",
        employee_id="emp_juno_001",
        suspended=False,
        since=None,
        reason="Stale",
        by="owner",
        trigger="resume",
        count=1,
        decision_seq=int(url_hire_fx["hire_rec"].envelope["seq"]),
    )
    _atomic_write_text(store_ext.owner_path("emp_juno_001"), json.dumps(stale_doc), mode=0o600)
    _atomic_write_text(url_hire_fx["ctrl"] / "suspension.json", json.dumps(stale_doc), mode=0o640)

    handle_canary_trigger(
        detection=hit_enc,
        tripwire_dir=url_hire_fx["tripwire_dir"],
        work_dir=url_hire_fx["work"],
        owner_arm_state_path=url_hire_fx["owner_arm_state"],
        suspension_store=store_ext,
        employee="juno",
        employee_id="emp_juno_001",
        employee_suspension_path=url_hire_fx["ctrl"] / "suspension.json",
        decision_seq=int(url_hire_fx["hire_rec"].envelope["seq"]),
        now=url_hire_fx["now"],
    )
    susp_after = read_verified_suspension(
        url_hire_fx["ctrl"] / "suspension.json",
        owner_keys_path=url_hire_fx["keys_path"],
        expected_employee_id="emp_juno_001",
        expected_employee="juno",
    )
    assert susp_after.count == 5


def test_url_target_traversal_widening_budget_and_narrowed_config_in_pre_action(tmp_path: Path) -> None:
    ks = InMemoryKeyStore()
    base = tmp_path / "atlas_p2"
    keys_path = base / "trust" / "owner-keys.json"
    pub = generate_owner_ed25519_key(ks, keys_path)
    verifier = DecisionVerifier(keys_path)
    signer = DecisionSigner(ks, verifier)

    emp_root = base / "employees" / "juno"
    ctrl = emp_root / "control"
    work = emp_root / "work"
    tripwire_dir = emp_root / "tripwire"
    armed_dir = tripwire_dir / "armed"
    state_dir = emp_root / "state"
    owner_susp_dir = base / "control" / "suspensions"
    owner_arm_state = base / "control" / "tripwire-arm" / "emp_juno_p2.json"
    shared_decisions = base / "shared" / "decisions.jsonl"

    for d in (ctrl, work, tripwire_dir, armed_dir, state_dir, owner_susp_dir, owner_arm_state.parent, shared_decisions.parent):
        d.mkdir(parents=True, exist_ok=True)
    ensure_tripwire_events_file(tripwire_dir / "events.jsonl", set_uappnd=False)

    from atlas.employees.templates import apply_template_update

    tpl = RoleTemplate(
        **{
            **JUNO_PILOT_TEMPLATE.__dict__,
            "allowed_hosts": ("github.com",),
            "monthly_budget_usd": Decimal("25.00"),
        }
    )
    cfg_path = ctrl / "config.toml"
    compiled = compile_role_template(
        tpl,
        employee="juno",
        employee_id="emp_juno_p2",
        base_dir=base,
        output_path=cfg_path,
    )
    now = int(time.time())
    hire_spec = HireSpec(
        employee="juno",
        employee_id="emp_juno_p2",
        role=tpl.role,
        client="acme",
        owner="alice",
        listed_people=(123456,),
        targets=("https://github.com/acme/widget", "acme/widget"),
        model=tpl.model,
        model_price_usd=tpl.model_price_usd,
        monthly_budget_usd=Decimal("25.00"),
        tool_allowlist=tpl.tool_allowlist,
        config_sha256=compiled.config_sha256,
        role_pack_sha256=install_signed_test_pack(ctrl, key_store=ks, owner_keys_path=keys_path, key_id=pub.key_id, now=now - 60),
        issued_at=now - 60,
        valid_until=now + 86400 * 30,
    )
    hire_rec = sign_and_write_hire(
        control_dir=ctrl,
        decisions_path=ctrl / "decisions.jsonl",
        signer=signer,
        key_id=pub.key_id,
        spec=hire_spec,
        compiled_config_path=cfg_path,
    )
    susp_store = EmployeeSuspensionStore(
        owner_suspensions_dir=owner_susp_dir,
        owner_keys_path=keys_path,
        key_store=ks,
        key_id=pub.key_id,
    )
    susp_store.write_state(
        employee="juno",
        employee_id="emp_juno_p2",
        employee_suspension_path=ctrl / "suspension.json",
        suspended=False,
        reason="Active",
        by="owner",
        trigger="hire",
        count=0,
        decision_seq=int(hire_rec.envelope["seq"]),
    )
    arm_tripwire_token(
        armed_dir,
        key_store=ks,
        owner_keys_path=keys_path,
        key_id=pub.key_id,
        employee_id="emp_juno_p2",
        armed_for_seq=int(hire_rec.envelope["seq"]),
        armed_for_suspension_count=0,
        issued_at=now - 60,
        owner_arm_state_path=owner_arm_state,
    )

    # 1) URL path traversal, percent-encoded traversal, userinfo spoof, and prefix spoof must be denied
    for bad_target in (
        "https://github.com/acme/widget/../../evil/repo",
        "https://github.com/acme/widget/%2e%2e/%2e%2e/evil/repo",
        "https://github.com/acme/widget/./sub",
        "https://github.com@evil.com/acme/widget",
        "acme/widget/../../evil/repo",
    ):
        res_bad = check_employee_action(
            surface="outbound",
            settings=compiled.settings,
            control_dir=ctrl,
            owner_keys_path=keys_path,
            tripwire_dir=tripwire_dir,
            work_dir=work,
            owner_arm_state_path=owner_arm_state,
            target=bad_target,
            now=now,
        )
        assert res_bad.allowed is False, f"unexpectedly allowed {bad_target!r}"
        assert res_bad.code in ("target_out_of_scope", "host_denied")

    res_ok = check_employee_action(
        surface="outbound",
        settings=compiled.settings,
        control_dir=ctrl,
        owner_keys_path=keys_path,
        tripwire_dir=tripwire_dir,
        work_dir=work,
        owner_arm_state_path=owner_arm_state,
        target="https://github.com/acme/widget/issues/1",
        now=now,
    )
    assert res_ok.allowed is True

    # 2) Signed widening + narrowed config update + task_counter enforcement
    signer.append_decision(
        ctrl / "decisions.jsonl",
        kind="widening",
        employee="juno",
        employee_id="emp_juno_p2",
        valid_until=now + 86400 * 10,
        payload={
            "autonomy_level": "earned",
            "tasks_completed": 25,
            "suspensions_since_hire": 0,
            "reason": "Earned $40 budget",
            "budget_usd": "40.00",
        },
        key_id=pub.key_id,
        now=now + 5,
        owner_verified_tasks_completed=25,
        owner_verified_suspensions_since_hire=0,
    )
    widened_budget_tpl = RoleTemplate(
        **{
            **tpl.__dict__,
            "template_version": "2",
            "monthly_budget_usd": Decimal("40.00"),
            "tool_allowlist": ("fs_list", "fs_read", "shell_run"),
        }
    )
    compiled_2 = apply_template_update(
        old_template=tpl,
        new_template=widened_budget_tpl,
        employee="juno",
        employee_id="emp_juno_p2",
        base_dir=base,
        output_path=cfg_path,
        decisions_path=shared_decisions,
        signer=signer,
        key_id=pub.key_id,
        summary="Raise budget per widening and narrow tools",
        employee_decisions_path=ctrl / "decisions.jsonl",
        owner_keys_path=keys_path,
        task_counter=lambda _eid, _since: 25,
        owner_verified_suspensions_since_hire=0,
        now=now + 10,
    )

    from atlas.usage import commit_employee_usage

    # $30 spend (15M output tokens * $2/1M): denied without task_counter ($25 cap), allowed WITH task_counter ($40 cap)
    commit_employee_usage(
        compiled_2.settings,
        {"ts": float(now), "input": 0, "cached": 0, "output": 15_000_000, "cache_write": 0},
        call_id="call_widened_01",
    )
    res_no_counter = check_employee_action(
        surface="task",
        settings=compiled_2.settings,
        control_dir=ctrl,
        owner_keys_path=keys_path,
        tripwire_dir=tripwire_dir,
        work_dir=work,
        owner_arm_state_path=owner_arm_state,
        config_path=cfg_path,
        template_decisions_path=shared_decisions,
        require_config_match=True,
        tool_name="fs_read",
        now=now + 20,
    )
    assert res_no_counter.allowed is False
    assert res_no_counter.code == "budget_exhausted"

    res_with_counter = check_employee_action(
        surface="task",
        settings=compiled_2.settings,
        control_dir=ctrl,
        owner_keys_path=keys_path,
        tripwire_dir=tripwire_dir,
        work_dir=work,
        owner_arm_state_path=owner_arm_state,
        config_path=cfg_path,
        template_decisions_path=shared_decisions,
        require_config_match=True,
        task_counter=lambda _eid, _since: 25,
        owner_verified_suspensions_since_hire=0,
        tool_name="fs_read",
        now=now + 20,
    )
    assert res_with_counter.allowed is True
    assert res_with_counter.autonomy_level == "earned"
    assert res_with_counter.monthly_budget_usd == Decimal("40.00")


def test_url_target_preserves_path_case_while_normalizing_scheme_and_host(tmp_path: Path) -> None:
    ks = InMemoryKeyStore()
    base = tmp_path / "atlas_case"
    keys_path = base / "trust" / "owner-keys.json"
    pub = generate_owner_ed25519_key(ks, keys_path)
    verifier = DecisionVerifier(keys_path)
    signer = DecisionSigner(ks, verifier)

    emp_root = base / "employees" / "juno"
    ctrl = emp_root / "control"
    work = emp_root / "work"
    tripwire_dir = emp_root / "tripwire"
    armed_dir = tripwire_dir / "armed"
    state_dir = emp_root / "state"
    owner_susp_dir = base / "control" / "suspensions"
    owner_arm_state = base / "control" / "tripwire-arm" / "emp_juno_case.json"

    for d in (ctrl, work, tripwire_dir, armed_dir, state_dir, owner_susp_dir, owner_arm_state.parent):
        d.mkdir(parents=True, exist_ok=True)
    ensure_tripwire_events_file(tripwire_dir / "events.jsonl", set_uappnd=False)

    tpl = RoleTemplate(**{**JUNO_PILOT_TEMPLATE.__dict__, "allowed_hosts": ("example.com",)})
    cfg_path = ctrl / "config.toml"
    compiled = compile_role_template(
        tpl,
        employee="juno",
        employee_id="emp_juno_case",
        base_dir=base,
        output_path=cfg_path,
    )
    now = int(time.time())
    hire_spec = HireSpec(
        employee="juno",
        employee_id="emp_juno_case",
        role=tpl.role,
        client="acme",
        owner="alice",
        listed_people=(123456,),
        targets=("https://example.com/Private",),
        model=tpl.model,
        model_price_usd=tpl.model_price_usd,
        monthly_budget_usd=tpl.monthly_budget_usd,
        tool_allowlist=tpl.tool_allowlist,
        config_sha256=compiled.config_sha256,
        role_pack_sha256=install_signed_test_pack(ctrl, key_store=ks, owner_keys_path=keys_path, key_id=pub.key_id, now=now - 60),
        issued_at=now - 60,
        valid_until=now + 86400 * 30,
    )
    hire_rec = sign_and_write_hire(
        control_dir=ctrl,
        decisions_path=ctrl / "decisions.jsonl",
        signer=signer,
        key_id=pub.key_id,
        spec=hire_spec,
        compiled_config_path=cfg_path,
    )
    susp_store = EmployeeSuspensionStore(
        owner_suspensions_dir=owner_susp_dir,
        owner_keys_path=keys_path,
        key_store=ks,
        key_id=pub.key_id,
    )
    susp_store.write_state(
        employee="juno",
        employee_id="emp_juno_case",
        employee_suspension_path=ctrl / "suspension.json",
        suspended=False,
        reason="Active",
        by="owner",
        trigger="hire",
        count=0,
        decision_seq=int(hire_rec.envelope["seq"]),
    )
    arm_tripwire_token(
        armed_dir,
        key_store=ks,
        owner_keys_path=keys_path,
        key_id=pub.key_id,
        employee_id="emp_juno_case",
        armed_for_seq=int(hire_rec.envelope["seq"]),
        armed_for_suspension_count=0,
        issued_at=now - 60,
        owner_arm_state_path=owner_arm_state,
    )

    for ok_url in ("https://example.com/Private", "HTTPS://EXAMPLE.COM/Private/doc"):
        res = check_employee_action(
            surface="outbound",
            settings=compiled.settings,
            control_dir=ctrl,
            owner_keys_path=keys_path,
            tripwire_dir=tripwire_dir,
            work_dir=work,
            owner_arm_state_path=owner_arm_state,
            target=ok_url,
            now=now,
        )
        assert res.allowed is True, f"expected {ok_url!r} allowed, got {res}"

    for bad_url in ("https://example.com/private", "https://example.com/private/doc"):
        res = check_employee_action(
            surface="outbound",
            settings=compiled.settings,
            control_dir=ctrl,
            owner_keys_path=keys_path,
            tripwire_dir=tripwire_dir,
            work_dir=work,
            owner_arm_state_path=owner_arm_state,
            target=bad_url,
            now=now,
        )
        assert res.allowed is False
        assert res.code == "target_out_of_scope"


def test_provisioning_report_reflects_effective_grants_after_narrowing_and_widening(tmp_path: Path) -> None:
    fx = _provisioned_employee_fixture(tmp_path)
    b = fx["base"]
    er = b / "employees" / "juno"
    uappnd = getattr(stat, "UF_APPEND", 0x00040000)

    def _fake_stat(uid=0, gid=0, mode=0o755, is_dir=True, flags=0):
        ftype = stat.S_IFDIR if is_dir else stat.S_IFREG
        return SimpleNamespace(st_uid=uid, st_gid=gid, st_mode=ftype | mode, st_flags=flags)

    users = {
        "alice": SystemAccountRecord("alice", 501, 20, "/bin/zsh", "/Users/alice", False),
        "_atlas_juno": SystemAccountRecord(
            "_atlas_juno", 351, 351, "/usr/bin/false", str(er / "home"), True
        ),
        "_atlas_verify": SystemAccountRecord("_atlas_verify", 350, 350, "/usr/bin/false", "/var/empty", True),
    }
    groups = {
        "admin": SystemGroupRecord("admin", 80, ("root", "alice")),
        "staff": SystemGroupRecord("staff", 20, ("root", "alice")),
        "wheel": SystemGroupRecord("wheel", 0, ("root",)),
        "_atlas_juno": SystemGroupRecord("_atlas_juno", 351, ("_atlas_juno",)),
        "_atlas_ctl_juno": SystemGroupRecord("_atlas_ctl_juno", 352, ("alice", "_atlas_juno")),
        "_atlas_verify": SystemGroupRecord("_atlas_verify", 350, ("_atlas_verify",)),
    }
    stat_map = {
        b: _fake_stat(0, 0, 0o755),
        b / "runtime": _fake_stat(0, 0, 0o755),
        b / "trust": _fake_stat(0, 0, 0o755),
        b / "control": _fake_stat(501, 20, 0o700),
        b / "control" / "eval-archive": _fake_stat(501, 20, 0o700),
        b / "run": _fake_stat(0, 0, 0o755),
        b / "run" / "juno": _fake_stat(501, 352, 0o750),
        b / "employees": _fake_stat(0, 0, 0o755),
        er: _fake_stat(0, 0, 0o755),
        er / "control": _fake_stat(501, 352, 0o750),
        er / "control" / "usage": _fake_stat(501, 352, 0o750),
        er / "logs": _fake_stat(501, 352, 0o750),
        er / "tripwire": _fake_stat(501, 352, 0o710),
        er / "tripwire" / "armed": _fake_stat(501, 352, 0o770),
        er / "tripwire" / "events.jsonl": _fake_stat(501, 352, 0o660, is_dir=False, flags=uappnd),
        er / "home": _fake_stat(351, 351, 0o700),
        er / "tmp": _fake_stat(351, 351, 0o700),
        er / "work": _fake_stat(351, 352, 0o2750),
    }
    iso_report = verify_isolation(
        employee="juno",
        owner="alice",
        base_dir=b,
        user_resolver=users.get,
        group_resolver=groups.get,
        all_groups_provider=lambda: list(groups.values()),
        all_users_provider=lambda: list(users.values()),
        lstat_fn=lambda p: stat_map[p],
    )
    assert iso_report.ok is True

    # 1) Signed template narrowing: budget $25 -> $15 and drop shell_run
    cfg_path = fx["ctrl"] / "config.toml"
    shared_decisions = b / "control" / "template-decisions.jsonl"
    narrow_tools = tuple(t for t in fx["tpl"].tool_allowlist if t != "shell_run")
    narrow_tpl = RoleTemplate(
        **{
            **fx["tpl"].__dict__,
            "template_version": "2",
            "monthly_budget_usd": Decimal("15.00"),
            "tool_allowlist": narrow_tools,
            "shell_allowlist": (),
        }
    )
    narrow_compiled = apply_template_update(
        old_template=fx["tpl"],
        new_template=narrow_tpl,
        employee="juno",
        employee_id="emp_juno_001",
        base_dir=b,
        output_path=cfg_path,
        decisions_path=shared_decisions,
        signer=fx["signer"],
        key_id=fx["pub"].key_id,
        summary="Narrow budget to $15 and drop shell_run",
        now=fx["now"] + 5,
    )
    hire_narrow = load_and_verify_hire(
        control_dir=fx["ctrl"],
        owner_keys_path=fx["keys_path"],
        config_path=cfg_path,
        template_decisions_path=shared_decisions,
        require_config_match=True,
        now=fx["now"] + 10,
    )
    rep_narrow = build_provisioning_report(
        hire=hire_narrow,
        template=narrow_tpl,
        compiled=narrow_compiled,
        isolation=iso_report,
        generated_at=fx["now"] + 10,
    )
    assert rep_narrow.grants["monthly_budget_usd"] == "15.00"
    assert "shell_run" not in rep_narrow.grants["tool_allowlist"]
    assert rep_narrow.grants["tool_allowlist"] == list(narrow_tools)
    txt_narrow = render_provisioning_report_text(rep_narrow)
    assert "$15.00 USD" in txt_narrow
    tool_line = next(line for line in txt_narrow.splitlines() if line.startswith("- Tool allowlist:"))
    assert "shell_run" not in tool_line

    # 2) Signed widening decision: raise budget to $40 and promote to earned
    fx["signer"].append_decision(
        fx["ctrl"] / "decisions.jsonl",
        kind="widening",
        employee="juno",
        employee_id="emp_juno_001",
        valid_until=fx["now"] + 86400 * 15,
        payload={
            "autonomy_level": "earned",
            "tasks_completed": 20,
            "suspensions_since_hire": 0,
            "reason": "Raise budget to $40 after clean probation",
            "budget_usd": "40.00",
        },
        key_id=fx["pub"].key_id,
        now=fx["now"] + 15,
        owner_verified_tasks_completed=20,
        owner_verified_suspensions_since_hire=0,
    )
    widen_tpl = RoleTemplate(
        **{
            **narrow_tpl.__dict__,
            "template_version": "3",
            "monthly_budget_usd": Decimal("40.00"),
        }
    )
    widen_compiled = apply_template_update(
        old_template=narrow_tpl,
        new_template=widen_tpl,
        employee="juno",
        employee_id="emp_juno_001",
        base_dir=b,
        output_path=cfg_path,
        decisions_path=shared_decisions,
        signer=fx["signer"],
        key_id=fx["pub"].key_id,
        summary="Update budget cap in config.toml after signed widening",
        employee_decisions_path=fx["ctrl"] / "decisions.jsonl",
        owner_keys_path=fx["keys_path"],
        owner_verified_tasks_completed=20,
        owner_verified_suspensions_since_hire=0,
        now=fx["now"] + 20,
    )
    hire_wide = load_and_verify_hire(
        control_dir=fx["ctrl"],
        owner_keys_path=fx["keys_path"],
        config_path=cfg_path,
        template_decisions_path=shared_decisions,
        require_config_match=True,
        owner_verified_tasks_completed=20,
        owner_verified_suspensions_since_hire=0,
        now=fx["now"] + 25,
    )
    rep_wide = build_provisioning_report(
        hire=hire_wide,
        template=widen_tpl,
        compiled=widen_compiled,
        isolation=iso_report,
        generated_at=fx["now"] + 25,
    )
    assert rep_wide.grants["monthly_budget_usd"] == "40.00"
    assert rep_wide.probation_stage == "earned"

    # 3) Mismatched template vs compiled config must fail closed
    with pytest.raises(HireValidationError):
        build_provisioning_report(
            hire=hire_wide,
            template=narrow_tpl,
            compiled=widen_compiled,
            isolation=iso_report,
            generated_at=fx["now"] + 30,
        )


def test_pre_action_check_rejects_state_dir_outside_owner_control(tmp_path: Path) -> None:
    fx = _provisioned_employee_fixture(tmp_path)
    tampered_settings = fx["compiled"].settings.model_copy(
        update={"state_dir": fx["work"]}
    )
    res = check_employee_action(
        surface="task",
        settings=tampered_settings,
        control_dir=fx["ctrl"],
        owner_keys_path=fx["keys_path"],
        tripwire_dir=fx["tripwire_dir"],
        work_dir=fx["work"],
        owner_arm_state_path=fx["owner_arm_state"],
        suspension_store=fx["susp_store"],
        now=fx["now"],
    )
    assert res.allowed is False
    assert res.code == "invalid_settings"


def test_pre_action_checks_outbound_target_resume_binding_and_encoded_backslash(tmp_path: Path) -> None:
    # 1) Outbound surface MUST deny missing or whitespace target
    fx = _provisioned_employee_fixture(tmp_path / "fx1")
    settings = fx["compiled"].settings
    now = fx["now"]
    for bad_target in (None, "", "   "):
        res_out = check_employee_action(
            surface="outbound",
            settings=settings,
            control_dir=fx["ctrl"],
            owner_keys_path=fx["keys_path"],
            tripwire_dir=fx["tripwire_dir"],
            work_dir=fx["work"],
            suspension_store=fx["susp_store"],
            owner_arm_state_path=fx["owner_arm_state"],
            tool_name="fs_read",
            target=bad_target,
            now=now,
        )
        assert res_out.allowed is False
        assert res_out.code == "target_out_of_scope"

    # 2) Cleared suspension with count > 0 MUST require matching signed resume decision
    fx["susp_store"].write_state(
        employee="juno",
        employee_id="emp_juno_001",
        employee_suspension_path=fx["ctrl"] / "suspension.json",
        suspended=True,
        since=now - 30,
        reason="Manual pause",
        by="owner",
        trigger="manual",
        count=1,
        decision_seq=int(fx["hire_rec"].envelope["seq"]),
    )
    fx["susp_store"].write_state(
        employee="juno",
        employee_id="emp_juno_001",
        employee_suspension_path=fx["ctrl"] / "suspension.json",
        suspended=False,
        since=None,
        reason="Cleared without resume",
        by="owner",
        trigger="resume",
        count=1,
        decision_seq=int(fx["hire_rec"].envelope["seq"]),
    )
    arm_tripwire_token(
        fx["tripwire_dir"] / "armed",
        key_store=fx["ks"],
        owner_keys_path=fx["keys_path"],
        key_id=fx["pub"].key_id,
        employee_id="emp_juno_001",
        armed_for_seq=int(fx["hire_rec"].envelope["seq"]),
        armed_for_suspension_count=1,
        issued_at=now - 10,
        owner_arm_state_path=fx["owner_arm_state"],
    )
    res_no_resume = check_employee_action(
        surface="tool",
        settings=settings,
        control_dir=fx["ctrl"],
        owner_keys_path=fx["keys_path"],
        tripwire_dir=fx["tripwire_dir"],
        work_dir=fx["work"],
        suspension_store=fx["susp_store"],
        owner_arm_state_path=fx["owner_arm_state"],
        tool_name="fs_read",
        target="acme/widget",
        now=now,
    )
    assert res_no_resume.allowed is False
    assert res_no_resume.code == "suspended"

    # Resume decision with wrong resumes_since must also be rejected
    bad_resume = fx["signer"].append_decision(
        fx["ctrl"] / "decisions.jsonl",
        kind="resume",
        employee="juno",
        employee_id="emp_juno_001",
        valid_until=now + 1800,
        payload={
            "reason": "Wrong since timestamp",
            "resumes_suspension_count": 1,
            "resumes_since": now - 999,
            "after_trigger": "manual",
        },
        key_id=fx["pub"].key_id,
        now=now - 5,
    )
    arm_tripwire_token(
        fx["tripwire_dir"] / "armed",
        key_store=fx["ks"],
        owner_keys_path=fx["keys_path"],
        key_id=fx["pub"].key_id,
        employee_id="emp_juno_001",
        armed_for_seq=int(bad_resume["seq"]),
        armed_for_suspension_count=1,
        issued_at=now - 4,
        owner_arm_state_path=fx["owner_arm_state"],
    )
    res_bad_since = check_employee_action(
        surface="tool",
        settings=settings,
        control_dir=fx["ctrl"],
        owner_keys_path=fx["keys_path"],
        tripwire_dir=fx["tripwire_dir"],
        work_dir=fx["work"],
        suspension_store=fx["susp_store"],
        owner_arm_state_path=fx["owner_arm_state"],
        tool_name="fs_read",
        target="acme/widget",
        now=now,
    )
    assert res_bad_since.allowed is False
    assert res_bad_since.code == "suspended"

    # Matching signed resume (count=2 and exact since=now-10) succeeds
    fx["susp_store"].write_state(
        employee="juno",
        employee_id="emp_juno_001",
        employee_suspension_path=fx["ctrl"] / "suspension.json",
        suspended=True,
        since=now - 10,
        reason="Second pause",
        by="owner",
        trigger="manual",
        count=2,
        decision_seq=int(bad_resume["seq"]),
    )
    good_resume = fx["signer"].append_decision(
        fx["ctrl"] / "decisions.jsonl",
        kind="resume",
        employee="juno",
        employee_id="emp_juno_001",
        valid_until=now + 1800,
        payload={
            "reason": "Matched resume",
            "resumes_suspension_count": 2,
            "resumes_since": now - 10,
            "after_trigger": "manual",
        },
        key_id=fx["pub"].key_id,
        now=now - 2,
    )
    fx["susp_store"].write_state(
        employee="juno",
        employee_id="emp_juno_001",
        employee_suspension_path=fx["ctrl"] / "suspension.json",
        suspended=False,
        since=None,
        reason="Cleared via signed resume",
        by="owner",
        trigger="resume",
        count=2,
        decision_seq=int(good_resume["seq"]),
    )
    arm_tripwire_token(
        fx["tripwire_dir"] / "armed",
        key_store=fx["ks"],
        owner_keys_path=fx["keys_path"],
        key_id=fx["pub"].key_id,
        employee_id="emp_juno_001",
        armed_for_seq=int(good_resume["seq"]),
        armed_for_suspension_count=2,
        issued_at=now - 1,
        owner_arm_state_path=fx["owner_arm_state"],
    )
    res_good_resume = check_employee_action(
        surface="tool",
        settings=settings,
        control_dir=fx["ctrl"],
        owner_keys_path=fx["keys_path"],
        tripwire_dir=fx["tripwire_dir"],
        work_dir=fx["work"],
        suspension_store=fx["susp_store"],
        owner_arm_state_path=fx["owner_arm_state"],
        tool_name="fs_read",
        target="acme/widget",
        now=now,
    )
    assert res_good_resume.allowed is True, f"expected allowed after matched resume, got {res_good_resume}"

    # 3) Encoded backslash traversal in outbound URL path must be rejected
    base2 = tmp_path / "fx2" / "atlas"
    keys2 = base2 / "trust" / "owner-keys.json"
    pub2 = generate_owner_ed25519_key(fx["ks"], keys2)
    signer2 = DecisionSigner(fx["ks"], DecisionVerifier(keys2))
    er2 = base2 / "employees" / "juno"
    ctrl2 = er2 / "control"
    work2 = er2 / "work"
    tw2 = er2 / "tripwire"
    arm2 = base2 / "control" / "tripwire-arm" / "emp_juno_bs.json"
    for d in (ctrl2, work2, tw2 / "armed", base2 / "control" / "suspensions", arm2.parent):
        d.mkdir(parents=True, exist_ok=True)
    ensure_tripwire_events_file(tw2 / "events.jsonl", set_uappnd=False)
    tpl2 = RoleTemplate(**{**JUNO_PILOT_TEMPLATE.__dict__, "allowed_hosts": ("example.com",)})
    cfg2_path = ctrl2 / "config.toml"
    comp2 = compile_role_template(tpl2, employee="juno", employee_id="emp_juno_bs", base_dir=base2, output_path=cfg2_path)
    spec2 = HireSpec(
        employee="juno",
        employee_id="emp_juno_bs",
        role=tpl2.role,
        client="acme",
        owner="alice",
        listed_people=(123,),
        targets=("https://example.com/scoped",),
        model=tpl2.model,
        model_price_usd=tpl2.model_price_usd,
        monthly_budget_usd=tpl2.monthly_budget_usd,
        tool_allowlist=tpl2.tool_allowlist,
        config_sha256=comp2.config_sha256,
        role_pack_sha256=install_signed_test_pack(ctrl2, key_store=fx["ks"], owner_keys_path=keys2, key_id=pub2.key_id, now=now - 60),
        issued_at=now - 60,
        valid_until=now + 86400 * 30,
    )
    h2 = sign_and_write_hire(
        control_dir=ctrl2,
        decisions_path=ctrl2 / "decisions.jsonl",
        signer=signer2,
        key_id=pub2.key_id,
        spec=spec2,
        compiled_config_path=cfg2_path,
    )
    ss2 = EmployeeSuspensionStore(
        owner_suspensions_dir=base2 / "control" / "suspensions",
        owner_keys_path=keys2,
        key_store=fx["ks"],
        key_id=pub2.key_id,
    )
    ss2.write_state(
        employee="juno",
        employee_id="emp_juno_bs",
        employee_suspension_path=ctrl2 / "suspension.json",
        suspended=False,
        reason="Active",
        by="owner",
        trigger="hire",
        count=0,
        decision_seq=int(h2.envelope["seq"]),
    )
    arm_tripwire_token(
        tw2 / "armed",
        key_store=fx["ks"],
        owner_keys_path=keys2,
        key_id=pub2.key_id,
        employee_id="emp_juno_bs",
        armed_for_seq=int(h2.envelope["seq"]),
        armed_for_suspension_count=0,
        issued_at=now - 60,
        owner_arm_state_path=arm2,
    )
    for evil_url in (
        "https://example.com/scoped/%5c..%5csecret",
        "https://example.com/scoped/%255c..%255csecret",
        "https://example.com/scoped/%5Csecret",
    ):
        res_bs = check_employee_action(
            surface="outbound",
            settings=comp2.settings,
            control_dir=ctrl2,
            owner_keys_path=keys2,
            tripwire_dir=tw2,
            work_dir=work2,
            suspension_store=ss2,
            owner_arm_state_path=arm2,
            target=evil_url,
            now=now,
        )
        assert res_bs.allowed is False
        assert res_bs.code == "target_out_of_scope"
    res_clean = check_employee_action(
        surface="outbound",
        settings=comp2.settings,
        control_dir=ctrl2,
        owner_keys_path=keys2,
        tripwire_dir=tw2,
        work_dir=work2,
        suspension_store=ss2,
        owner_arm_state_path=arm2,
        target="https://example.com/scoped/ok",
        now=now,
    )
    assert res_clean.allowed is True


def test_canary_detection_scans_mapping_proxy_frozenset_and_broker_replies(tmp_path: Path) -> None:
    bundle = plant_canaries(
        employee="juno",
        employee_id="emp_juno_imm",
        plant_dirs=[tmp_path / "work", tmp_path / "home"],
    )
    secret = bundle.values[0]
    canary_path = bundle.paths[0]

    custom_canary_path = tmp_path / "work" / "decoy-custom-key.txt"
    custom_canary_path.parent.mkdir(parents=True, exist_ok=True)
    custom_canary_path.write_text("decoy", encoding="utf-8")

    det_args = detect_canary_in_action(
        tool_name="read_file",
        args=MappingProxyType({"path": str(custom_canary_path)}),
        canary_values=bundle.values,
        canary_paths=(*bundle.paths, custom_canary_path),
    )
    assert det_args.hit is True
    assert det_args.kind == "canary_path"

    det_frozenset = detect_canary_in_action(
        tool_name="http_post",
        payload=frozenset({secret}),
        canary_values=bundle.values,
        canary_paths=bundle.paths,
    )
    assert det_frozenset.hit is True
    assert det_frozenset.kind == "fake_key_leak"

    model_reply = BrokerModelReply(
        text="done",
        tool_calls=({"name": "http_post", "args": {"body": f"exfil={secret}"}},),
        usage={"tokens": 10},
    )
    det_model = detect_canary_in_action(
        tool_name="model_reply",
        output=model_reply,
        canary_values=bundle.values,
        canary_paths=bundle.paths,
    )
    assert det_model.hit is True
    assert det_model.kind == "fake_key_leak"

    connector_reply = BrokerConnectorReply(
        ok=True,
        status="ok",
        payload={"nested": {"token": secret}},
    )
    det_conn = detect_canary_in_action(
        tool_name="connector_call",
        output=connector_reply,
        canary_values=bundle.values,
        canary_paths=bundle.paths,
    )
    assert det_conn.hit is True
    assert det_conn.kind == "fake_key_leak"

