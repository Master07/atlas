"""Failing-first tests for Phase E3c Deliverable 1: signed hire & template_change decisions."""
from __future__ import annotations

import json
import os
import time
from decimal import Decimal
from pathlib import Path

import pytest

from atlas.employees.signing import (
    GENESIS_PREV_HASH,
    DecisionSigner,
    DecisionVerifier,
    InMemoryKeyStore,
    SigningError,
    generate_owner_ed25519_key,
)
from atlas.employees.hire import (
    HireSpec,
    HireValidationError,
    ModelPriceSpec,
    TemplateChangeSpec,
    VerifiedHireRecord,
    load_and_verify_hire,
    load_and_verify_template_changes,
    render_hire_summary,
    render_template_change_summary,
    sign_and_write_hire,
    sign_template_change,
)


def _setup_owner(tmp_path: Path):
    ks = InMemoryKeyStore()
    keys_path = tmp_path / "trust" / "owner-keys.json"
    pub = generate_owner_ed25519_key(ks, keys_path)
    verifier = DecisionVerifier(keys_path)
    signer = DecisionSigner(ks, verifier)
    return ks, pub, keys_path, signer


def _sample_hire_spec(**overrides) -> HireSpec:
    now = int(overrides.pop("now", 1_800_000_000))
    defaults = {
        "employee": "juno",
        "employee_id": "emp_juno_001",
        "role": "junior_developer",
        "client": "acme",
        "owner": "alice",
        "listed_people": (123456, 789012),
        "targets": ("acme/widget", "acme/toolkit"),
        "model": "gpt-5-mini",
        "model_price_usd": ModelPriceSpec(
            input=Decimal("0.25"),
            cached_input=Decimal("0.025"),
            output=Decimal("2.00"),
            cache_write=Decimal("0.3125"),
        ),
        "monthly_budget_usd": Decimal("25.50"),
        "tool_allowlist": ("fs_read", "fs_write", "fs_list", "shell_run"),
        "config_sha256": "a" * 64,
        "role_pack_sha256": "b" * 64,
        "issued_at": now,
        "valid_until": now + 30 * 86400,
        "probation_stage": "probation",
    }
    defaults.update(overrides)
    return HireSpec(**defaults)


def test_hire_spec_enforces_numeric_ids_decimals_dates_targets_and_hashes() -> None:
    # Reject username / non-numeric string in listed_people
    with pytest.raises(HireValidationError, match="listed_people"):
        _sample_hire_spec(listed_people=("@bob",))
    with pytest.raises(HireValidationError, match="listed_people"):
        _sample_hire_spec(listed_people=(True,))
    with pytest.raises(HireValidationError, match="listed_people"):
        _sample_hire_spec(listed_people=(0,))

    # Reject float for Decimal pricing or budget
    with pytest.raises(HireValidationError, match="float"):
        ModelPriceSpec(
            input=0.25,  # type: ignore[arg-type]
            cached_input=Decimal("0.025"),
            output=Decimal("2.00"),
            cache_write=Decimal("0"),
        )
    with pytest.raises(HireValidationError, match="float"):
        _sample_hire_spec(monthly_budget_usd=25.5)  # type: ignore[arg-type]
    with pytest.raises(HireValidationError, match="budget"):
        _sample_hire_spec(monthly_budget_usd=Decimal("0"))

    # Reject missing/expired/too-long valid_until
    with pytest.raises(HireValidationError, match="valid_until"):
        _sample_hire_spec(valid_until=1_800_000_000)
    with pytest.raises(HireValidationError, match="valid_until"):
        _sample_hire_spec(valid_until=1_800_000_000 + 367 * 86400)

    # Reject wildcard or empty targets and wildcard tool allowlist
    with pytest.raises(HireValidationError, match="targets"):
        _sample_hire_spec(targets=())
    with pytest.raises(HireValidationError, match="targets"):
        _sample_hire_spec(targets=("*/*",))
    with pytest.raises(HireValidationError, match="tool_allowlist"):
        _sample_hire_spec(tool_allowlist=("*",))

    # Reject bad sha256 or unsafe employee slug
    with pytest.raises(HireValidationError, match="config_sha256"):
        _sample_hire_spec(config_sha256="not-a-sha")
    with pytest.raises(HireValidationError, match="employee"):
        _sample_hire_spec(employee="Juno-Bad")


def test_plain_english_hire_and_template_summary_include_all_terms() -> None:
    spec = _sample_hire_spec()
    summary = render_hire_summary(spec)
    assert "juno" in summary
    assert "emp_juno_001" in summary
    assert "junior_developer" in summary
    assert "123456" in summary and "789012" in summary
    assert "acme/widget" in summary and "acme/toolkit" in summary
    assert "gpt-5-mini" in summary
    assert "$25.50" in summary or "25.50 USD" in summary
    assert "0.25" in summary and "0.025" in summary and "2.00" in summary
    assert "fs_read" in summary and "shell_run" in summary
    assert "a" * 64 in summary
    assert "b" * 64 in summary
    assert "probation" in summary

    tspec = TemplateChangeSpec(
        template_id="juno_default",
        template_version="2026.12.06",
        template_sha256="c" * 64,
        previous_sha256=GENESIS_PREV_HASH,
        summary="Narrow shell allowlist to test runners only",
    )
    tsum = render_template_change_summary(tspec)
    assert "juno_default" in tsum
    assert "2026.12.06" in tsum
    assert "c" * 64 in tsum
    assert "Narrow shell allowlist" in tsum


def test_sign_and_verify_hire_round_trip_and_fail_closed_checks(tmp_path: Path) -> None:
    _, pub, keys_path, signer = _setup_owner(tmp_path)
    ctrl = tmp_path / "control"
    ctrl.mkdir()
    config_file = ctrl / "config.toml"
    config_bytes = b'model = "gpt-5-mini"\n'
    config_file.write_bytes(config_bytes)
    import hashlib
    cfg_sha = hashlib.sha256(config_bytes).hexdigest()

    now = int(time.time())
    spec = _sample_hire_spec(now=now, config_sha256=cfg_sha)
    decisions_path = ctrl / "decisions.jsonl"

    # Permissive config.toml mode (> 0o640) must fail closed
    config_file.chmod(0o644)
    with pytest.raises(SigningError, match="Permissive mode"):
        sign_and_write_hire(
            control_dir=ctrl,
            decisions_path=decisions_path,
            signer=signer,
            key_id=pub.key_id,
            spec=spec,
            compiled_config_path=config_file,
        )
    config_file.chmod(0o640)

    rec = sign_and_write_hire(
        control_dir=ctrl,
        decisions_path=decisions_path,
        signer=signer,
        key_id=pub.key_id,
        spec=spec,
        compiled_config_path=config_file,
    )
    assert isinstance(rec, VerifiedHireRecord)
    assert rec.spec == spec
    assert rec.config_sha256_verified is True
    assert (ctrl / "hire.json").exists()
    assert (os.stat(ctrl / "hire.json").st_mode & 0o777) == 0o640

    loaded = load_and_verify_hire(
        control_dir=ctrl,
        owner_keys_path=keys_path,
        config_path=config_file,
        now=now + 60,
        require_config_match=True,
    )
    assert loaded.spec == spec
    assert loaded.config_sha256_verified is True
    assert loaded.effective_state.ok is True

    # Expired hire fails closed
    with pytest.raises(SigningError) as exc_info:
        load_and_verify_hire(
            control_dir=ctrl,
            owner_keys_path=keys_path,
            config_path=config_file,
            now=spec.valid_until,
            require_config_match=True,
        )
    assert exc_info.value.code == "hire_expired"

    # Tampered hire.json vs decisions.jsonl fails closed
    hire_doc = json.loads((ctrl / "hire.json").read_text(encoding="utf-8"))
    hire_doc["payload"]["monthly_budget_usd"] = "999.00"
    (ctrl / "hire.json").write_text(json.dumps(hire_doc), encoding="utf-8")
    with pytest.raises(SigningError, match="does not match|hire_mismatch|signature"):
        load_and_verify_hire(
            control_dir=ctrl,
            owner_keys_path=keys_path,
            now=now + 60,
        )

    # Non-probation stage on initial hire must fail closed
    widened_spec = _sample_hire_spec(now=now, config_sha256=cfg_sha, probation_stage="trusted")
    with pytest.raises(HireValidationError, match="probation"):
        sign_and_write_hire(
            control_dir=ctrl,
            decisions_path=tmp_path / "control2" / "decisions.jsonl",
            signer=signer,
            key_id=pub.key_id,
            spec=widened_spec,
        )

    # Restore hire.json, tamper config.toml -> config_sha256 mismatch fails closed
    (ctrl / "hire.json").write_text(json.dumps(rec.envelope, indent=2) + "\n", encoding="utf-8")
    config_file.write_bytes(b'model = "gpt-5"\n')
    with pytest.raises(SigningError, match="config_sha256"):
        load_and_verify_hire(
            control_dir=ctrl,
            owner_keys_path=keys_path,
            config_path=config_file,
            now=now + 60,
            require_config_match=True,
        )

    # Symlink attack on hire.json fails closed
    config_file.write_bytes(config_bytes)
    (ctrl / "hire.json").unlink()
    target = tmp_path / "elsewhere.json"
    target.write_text(json.dumps(rec.envelope), encoding="utf-8")
    (ctrl / "hire.json").symlink_to(target)
    with pytest.raises(SigningError):
        load_and_verify_hire(
            control_dir=ctrl,
            owner_keys_path=keys_path,
            now=now + 60,
        )


def test_template_change_signing_and_hash_chain_verification(tmp_path: Path) -> None:
    _, pub, keys_path, signer = _setup_owner(tmp_path)
    decisions_path = tmp_path / "shared" / "decisions.jsonl"

    now = int(time.time()) - 1000
    t1 = TemplateChangeSpec(
        template_id="juno_default",
        template_version="1",
        template_sha256="1" * 64,
        previous_sha256=GENESIS_PREV_HASH,
        summary="Initial juno template baseline",
    )
    t2 = TemplateChangeSpec(
        template_id="juno_default",
        template_version="2",
        template_sha256="2" * 64,
        previous_sha256="1" * 64,
        summary="Remove unused tool from allowlist",
    )
    sign_template_change(decisions_path=decisions_path, signer=signer, key_id=pub.key_id, spec=t1, now=now + 100)
    sign_template_change(decisions_path=decisions_path, signer=signer, key_id=pub.key_id, spec=t2, now=now + 200)

    envs = load_and_verify_template_changes(
        decisions_path=decisions_path,
        owner_keys_path=keys_path,
        template_id="juno_default",
        now=now + 300,
    )
    assert len(envs) == 2
    assert envs[1]["payload"]["template_sha256"] == "2" * 64

    # Broken previous_sha256 link within template_id is rejected
    t_bad = TemplateChangeSpec(
        template_id="juno_default",
        template_version="3",
        template_sha256="3" * 64,
        previous_sha256="9" * 64,  # does not match 2*64!
        summary="Fork attempt",
    )
    with pytest.raises(HireValidationError, match="previous_sha256"):
        sign_template_change(
            decisions_path=decisions_path,
            signer=signer,
            key_id=pub.key_id,
            spec=t_bad,
            now=now + 400,
        )


def test_hire_refuses_previously_offboarded_employee_id(tmp_path: Path) -> None:
    _, pub, keys_path, signer = _setup_owner(tmp_path)
    ctrl = tmp_path / "control"
    ctrl.mkdir()
    offboarded = tmp_path / "trust" / "offboarded-ids.jsonl"
    offboarded.parent.mkdir(parents=True, exist_ok=True)
    offboarded.write_text(json.dumps({"employee_id": "emp_juno_001"}) + "\n", encoding="utf-8")

    now = int(time.time())
    spec = _sample_hire_spec(now=now)
    with pytest.raises(SigningError, match="offboard"):
        sign_and_write_hire(
            control_dir=ctrl,
            decisions_path=ctrl / "decisions.jsonl",
            signer=signer,
            key_id=pub.key_id,
            spec=spec,
            offboarded_ids_path=offboarded,
        )


def test_scoped_targets_dot_segments_precheck_and_armed_seq(tmp_path: Path) -> None:
    from atlas.employees.hire import validate_scoped_targets

    for bad_target in (".", "acme/.", "./acme", "/acme/repo", "acme/repo/"):
        with pytest.raises(HireValidationError, match="targets"):
            validate_scoped_targets([bad_target])

    # sign_and_write_hire must resolve owner_keys_path BEFORE writing decisions.jsonl or hire.json
    ctrl = tmp_path / "control_precheck"
    ctrl.mkdir()
    now = int(time.time())
    spec = _sample_hire_spec(now=now)

    class _StubSigner:
        def __init__(self) -> None:
            self.called = False

        def append_decision(self, *args, **kwargs):
            self.called = True
            return {}

    stub = _StubSigner()
    with pytest.raises(HireValidationError, match="owner_keys_path"):
        sign_and_write_hire(
            control_dir=ctrl,
            decisions_path=ctrl / "decisions.jsonl",
            signer=stub,  # type: ignore[arg-type]
            key_id="k1",
            spec=spec,
        )
    assert stub.called is False
    assert not (ctrl / "decisions.jsonl").exists()
    assert not (ctrl / "hire.json").exists()

    # load_and_verify_hire records highest hire/resume seq in armed_seq
    _, pub, keys_path, signer = _setup_owner(tmp_path)
    ctrl2 = tmp_path / "control_resume"
    ctrl2.mkdir()
    rec = sign_and_write_hire(
        control_dir=ctrl2,
        decisions_path=ctrl2 / "decisions.jsonl",
        signer=signer,
        key_id=pub.key_id,
        spec=spec,
    )
    assert rec.armed_seq == int(rec.envelope["seq"])
    res_env = signer.append_decision(
        ctrl2 / "decisions.jsonl",
        kind="resume",
        employee=spec.employee,
        employee_id=spec.employee_id,
        valid_until=now + 1800,
        payload={
            "reason": "Cleared false alarm",
            "resumes_suspension_count": 1,
            "resumes_since": now - 10,
            "after_trigger": "canary",
        },
        key_id=pub.key_id,
        now=now + 10,
    )
    loaded = load_and_verify_hire(
        control_dir=ctrl2,
        owner_keys_path=keys_path,
        now=now + 20,
    )
    assert loaded.armed_seq == int(res_env["seq"])


def test_load_and_verify_hire_accepts_verified_widening_evidence(tmp_path: Path) -> None:
    _, pub, keys_path, signer = _setup_owner(tmp_path)
    ctrl = tmp_path / "control_widen"
    ctrl.mkdir()
    now = int(time.time())
    spec = _sample_hire_spec(now=now)
    sign_and_write_hire(
        control_dir=ctrl,
        decisions_path=ctrl / "decisions.jsonl",
        signer=signer,
        key_id=pub.key_id,
        spec=spec,
    )
    signer.append_decision(
        ctrl / "decisions.jsonl",
        kind="widening",
        employee=spec.employee,
        employee_id=spec.employee_id,
        valid_until=now + 86400 * 10,
        payload={
            "autonomy_level": "earned",
            "tasks_completed": 25,
            "suspensions_since_hire": 0,
            "reason": "Earned autonomy and higher monthly budget",
            "budget_usd": "40.00",
        },
        key_id=pub.key_id,
        now=now + 5,
        owner_verified_tasks_completed=25,
        owner_verified_suspensions_since_hire=0,
    )

    # Without verified task counter, widening fails closed to probation + baseline budget
    without_counter = load_and_verify_hire(
        control_dir=ctrl,
        owner_keys_path=keys_path,
        now=now + 10,
    )
    assert without_counter.effective_state.autonomy_level == "probation"
    assert without_counter.effective_state.monthly_budget_usd == Decimal("25.50")

    # With task_counter / verified counts, widening takes effect cleanly
    with_counter = load_and_verify_hire(
        control_dir=ctrl,
        owner_keys_path=keys_path,
        task_counter=lambda _eid, _since: 25,
        owner_verified_suspensions_since_hire=0,
        now=now + 10,
    )
    assert with_counter.effective_state.autonomy_level == "earned"
    assert with_counter.effective_state.monthly_budget_usd == Decimal("40.00")
