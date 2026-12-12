"""E7 review round 5: regression tests for the findings fixed after the fifth outside review."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from atlas.broker import BrokerError
from atlas.employees.role_pack import RolePackError
from atlas.providers.base import ToolCall
from role_pack_support import install_signed_test_pack
from test_e7_review_round1 import NOW, _load, _plant_old_pack, _tree, hiring, owner  # noqa: F401 (fixtures)
from test_e7_role_pack_broker import live  # noqa: F401 (fixture)

posix = pytest.mark.skipif(os.name != "posix", reason="POSIX files")
ATTEMPT = "0123456789abcdef0123456789abcdef"
BACKUP = f".role-pack.leftover-{ATTEMPT}"


# --- R5-P1-1: once published, a later failure never undoes the hire ------------------------------------------

@posix
def test_r5_report_failure_after_publishing_keeps_the_hire(hiring, monkeypatch) -> None:
    from atlas.employees.hire_attempt import MARKER

    cli_ops, paths, hire, ks, pub = hiring
    _plant_old_pack(paths, ks, pub)

    def broken_report(**_k):
        raise RuntimeError("report failed")

    monkeypatch.setattr(cli_ops, "allocate_account_ids", broken_report)
    with pytest.raises(RuntimeError, match="report failed") as exc:
        hire(apply_provisioning_report=True)
    assert any("is in place and can run" in n for n in getattr(exc.value, "__notes__", []))
    assert paths["hire_json"].is_file() and (paths["armed_dir"] / "token.json").is_file()
    assert (paths["control_dir"] / MARKER).exists()
    # The next attempt finishes it in place: the older pack goes, the hire stays.
    monkeypatch.undo()
    monkeypatch.setattr(cli_ops, "assert_owner_cli_account", lambda **_: "alice")
    with pytest.raises(FileExistsError, match="already exists"):
        hire(now=int(time.time()) - 5)
    assert paths["hire_json"].is_file() and not (paths["control_dir"] / MARKER).exists()
    assert not list(paths["control_dir"].glob(".role-pack.leftover-*"))


# --- R5-P1-2: a macOS ACL entry that grants, with inherit flags, is still refused --------------------------

@pytest.mark.skipif(sys.platform != "darwin", reason="macOS ACLs")
def test_r5_granting_acl_with_inherit_flags_is_refused(tmp_path: Path) -> None:
    from atlas.employees.role_pack_tree import acl_problem

    ctrl = tmp_path / "control"
    ctrl.mkdir(mode=0o750)
    subprocess.run(["chmod", "+a", "everyone allow read,file_inherit,directory_inherit", str(ctrl)], check=True)
    assert "access-control list" in (acl_problem(ctrl) or "")


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS ACLs")
def test_r5_deny_with_inherit_flags_is_still_accepted(owner, tmp_path: Path) -> None:
    _root, keys, _sign, store, kid = owner
    ctrl = tmp_path / "control"
    ctrl.mkdir(mode=0o750)
    sha = install_signed_test_pack(ctrl, key_store=store, owner_keys_path=keys, key_id=kid, now=NOW)
    subprocess.run(["chmod", "+a", "everyone deny delete,file_inherit", str(ctrl)], check=True)
    assert _load(ctrl / "role-pack", keys, expected_manifest_sha256=sha, mounted=True)


# --- R5-P2-1/2/3: recovery's own phases, odd backups, and moves by recorded step ---------------------------

def _paths(tmp_path: Path) -> dict:
    ctrl = tmp_path / "emp" / "control"
    ctrl.mkdir(parents=True)
    armed = tmp_path / "emp" / "tripwire" / "armed"
    armed.mkdir(parents=True)
    return {"control_dir": ctrl, "armed_dir": armed}


def _marker(paths, steps, **extra) -> None:
    from atlas.employees.hire_attempt import MARKER

    record = {"employee": "juno", "employee_id": "emp_juno_1", "started_at": 1, "attempt_id": ATTEMPT,
              "pack_backup": BACKUP, "preexisting": [], "steps": steps, **extra}
    (paths["control_dir"] / MARKER).write_text(json.dumps(record), encoding="utf-8")


def _recover(paths):
    from atlas.employees.hire_attempt import recover_interrupted_hire

    return recover_interrupted_hire(paths, employee="juno")


def test_r5_recovery_that_stopped_after_restoring_never_archives_the_restored_pack(tmp_path: Path) -> None:
    paths = _paths(tmp_path)
    ctrl = paths["control_dir"]
    (ctrl / "role-pack").mkdir()
    (ctrl / "role-pack" / "never.md").write_text("older pack, already put back", encoding="utf-8")
    _marker(paths, ["move_old_pack", "install_pack"], preexisting=["role-pack"], recovery_archived=True)
    _recover(paths)
    assert (ctrl / "role-pack" / "never.md").read_text() == "older pack, already put back"


def test_r5_recovery_that_stopped_before_restoring_puts_the_pack_back(tmp_path: Path) -> None:
    paths = _paths(tmp_path)
    ctrl = paths["control_dir"]
    (ctrl / BACKUP).mkdir()
    (ctrl / BACKUP / "never.md").write_text("older pack", encoding="utf-8")
    _marker(paths, ["move_old_pack", "install_pack"], preexisting=["role-pack"], recovery_archived=True)
    _recover(paths)
    assert (ctrl / "role-pack" / "never.md").read_text() == "older pack"


def test_r5_a_published_hire_whose_backup_is_a_plain_file_still_finishes(tmp_path: Path) -> None:
    from atlas.employees.hire_attempt import MARKER

    paths = _paths(tmp_path)
    (paths["control_dir"] / BACKUP).write_text("not a folder", encoding="utf-8")
    _marker(paths, ["move_old_pack", "install_pack", "suspension", "published"])
    out = _recover(paths)
    assert out["finished_in_place"] and not (paths["control_dir"] / MARKER).exists()
    assert not (paths["control_dir"] / BACKUP).exists()


def test_r5_recovery_moves_only_files_whose_step_was_recorded(tmp_path: Path) -> None:
    paths = _paths(tmp_path)
    ctrl = paths["control_dir"]
    (ctrl / "config.toml").symlink_to(ctrl / "nowhere")  # a broken link that was there before
    (paths["armed_dir"] / "token.json").write_text("an earlier token", encoding="utf-8")
    _marker(paths, ["install_pack", "arm"], preexisting=["token.json"])
    _recover(paths)
    assert (ctrl / "config.toml").is_symlink()  # write_config was never recorded
    assert (paths["armed_dir"] / "token.json").read_text() == "an earlier token"


# --- R5-P2-5: a reused adapter never carries one call's signed text into another --------------------------

def test_r5_reused_adapter_checks_only_the_call_that_asks() -> None:
    from atlas.providers.openai_compat import OpenAICompatClient

    body = {"choices": [{"message": {"content": "ok"}}], "usage": {"prompt_tokens": 1, "completion_tokens": 1}}
    client = OpenAICompatClient("m", "http://local.test/v1",
                                client=httpx.Client(transport=httpx.MockTransport(lambda _r: httpx.Response(200, json=body))))
    signed = [{"role": "system", "content": "SIGNED"}, {"role": "user", "content": "hi"}]
    assert client.chat(signed, [], required_system_prompt="SIGNED").text == "ok"
    other = [{"role": "system", "content": "something else"}, {"role": "user", "content": "hi"}]
    assert client.chat(other, []).text == "ok"


# --- R5-P2-6: text that can't be sent is refused before anything is charged -------------------------------

def test_r5_lone_surrogate_in_tool_arguments_is_refused(live) -> None:
    _fx, provider, system, call = live
    bad = ToolCall(id="c1", name="fs_read", arguments={"opts": {"path": "a\ud800b"}})
    with pytest.raises(BrokerError) as exc:
        call([system, {"role": "user", "content": "hi"},
              {"role": "assistant", "content": "", "tool_calls": [bad]},
              {"role": "tool", "tool_call_id": "c1", "content": "x"}])
    assert exc.value.code == "bad_request" and provider.calls == []


# --- R5-P2-7: a file before `..` is refused, as the system would --------------------------------------------

@posix
def test_r5_file_before_dot_dot_is_refused(tmp_path: Path) -> None:
    from atlas.employees import role_pack_tree

    (tmp_path / "file").write_text("x", encoding="utf-8")
    (tmp_path / "control").mkdir()
    with pytest.raises(RolePackError, match="not a folder"):
        role_pack_tree._resolve_through_system_links(Path(f"{tmp_path}/file/../control"),
                                                     frozenset({0, os.getuid()}))


# --- R5-P2-8: a default ACL on a folder on the way is fine; on the control folder it is not ----------------

def test_r5_default_acl_counts_only_on_the_control_folder() -> None:
    from atlas.employees.role_pack_tree import _linux_check

    _linux_check(lambda: ["system.posix_acl_default"], "/parent", ancestor=True)
    with pytest.raises(RolePackError):
        _linux_check(lambda: ["system.posix_acl_access"], "/parent", ancestor=True)
    with pytest.raises(RolePackError):
        _linux_check(lambda: ["system.posix_acl_default"], "/control")


# --- R5-P3-1: `pack verify --installed` never guesses the owner ---------------------------------------------

def test_r5_pack_verify_refuses_without_the_owner_control_folder(tmp_path: Path) -> None:
    from atlas.employees.cli_ops import _installed_pack_owner_uid

    with pytest.raises(RolePackError, match="can't tell who owns"):
        _installed_pack_owner_uid(tmp_path)
    (tmp_path / "control").write_text("not a folder", encoding="utf-8")
    with pytest.raises(RolePackError, match="not a folder"):
        _installed_pack_owner_uid(tmp_path)


# --- R5-P3-2: decision drift has its own, retryable code ---------------------------------------------------

def test_r5_decision_drift_has_its_own_code() -> None:
    from atlas.employees.protocol import ERROR_CODES

    assert "decision_state_changed" in ERROR_CODES


# --- A · R1 P2.1 rest: the agent's prompt and playbooks expect the guard's owner --------------------------

def test_r5_agent_settings_pin_the_guards_owner_uid(live, tmp_path: Path) -> None:
    from atlas.agent.loop import _settings_bound_to_guard
    from atlas.employees.runtime_guard import resolve_employee_guard

    fx, *_ = live
    guard = SimpleNamespace(control_dir=fx["control_dir"], owner_keys_path=fx["keys_path"], expected_owner_uid=4242)
    bound = _settings_bound_to_guard(fx["settings"], guard)
    assert bound.employee.expected_owner_uid == 4242
    resolved = resolve_employee_guard(bound)
    assert resolved is not None and resolved.expected_owner_uid == 4242
