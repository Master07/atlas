"""E7 review round 4: regression tests for the findings fixed after the fourth outside review.

Hire recovery (the step journal) is covered in test_e7_review_round2.py, next to the recovery tests it
replaced.
"""
from __future__ import annotations

import errno
import os
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from atlas.broker import BrokerError
from atlas.broker.task_starts import TaskStartsStore
from atlas.employees.role_pack import RolePackError
from atlas.providers.base import SystemPromptChanged, ToolCall
from role_pack_support import install_signed_test_pack
from test_e7_review_round1 import NOW, _load, owner  # noqa: F401 (fixture)
from test_e7_role_pack_broker import live  # noqa: F401 (fixture)

posix = pytest.mark.skipif(os.name != "posix", reason="POSIX files")


# --- R4-P2-4: tool call ids need only be unique within one batch --------------------------------------------

def test_r4_the_same_tool_call_id_in_two_turns_is_accepted(live) -> None:
    _fx, provider, system, call = live
    turn = [{"role": "assistant", "content": "", "tool_calls": [ToolCall(id="fs_read", name="fs_read", arguments={})]},
            {"role": "tool", "tool_call_id": "fs_read", "content": "x"}]
    assert call([system, {"role": "user", "content": "hi"}, *turn, *turn]).text == "ok"
    assert len(provider.calls) == 1


def test_r4_openai_compatible_reply_without_ids_gets_fresh_ids() -> None:
    from atlas.providers.openai_compat import OpenAICompatClient

    body = {"choices": [{"message": {"content": None, "tool_calls": [
        {"function": {"name": "fs_read", "arguments": "{}"}},
        {"function": {"name": "fs_read", "arguments": "{}"}}]}}]}
    transport = httpx.MockTransport(lambda _req: httpx.Response(200, json=body))
    client = OpenAICompatClient("m", "http://local.test/v1", client=httpx.Client(transport=transport))
    ids = [c.id for c in client.chat([{"role": "user", "content": "hi"}], []).tool_calls]
    assert len(set(ids)) == 2 and "fs_read" not in ids


# --- R4 (round-2 P2-1 rest): tool arguments must be plain JSON values all the way down ----------------------

def test_r4_nested_non_json_argument_is_refused_before_dispatch(live) -> None:
    _fx, provider, system, call = live
    bad = ToolCall(id="c1", name="fs_read", arguments={"opts": {"limit": float("inf")}})
    with pytest.raises(BrokerError) as exc:
        call([system, {"role": "user", "content": "hi"},
              {"role": "assistant", "content": "", "tool_calls": [bad]},
              {"role": "tool", "tool_call_id": "c1", "content": "x"}])
    assert exc.value.code == "bad_request" and provider.calls == []


# --- R4-P2-5: a call refused before anything was sent gives its step back ----------------------------------

def test_r4_wire_refusal_gives_back_the_task_step(live, monkeypatch) -> None:
    from atlas.broker import broker as broker_mod

    fx, provider, system, call = live
    word = system["content"].split()[5]
    real = broker_mod.redact_messages
    calls = []

    def filter_(msgs):
        calls.append(1)
        out = real(msgs)
        return [{**m, "content": str(m.get("content", "")).replace(word, "***")} for m in out] if len(calls) > 2 else out

    monkeypatch.setattr(broker_mod, "redact_messages", filter_)
    store = TaskStartsStore(fx["owner_ctrl"] / "task-starts.db")
    before = store.get("t1").steps_used if hasattr(store, "get") else None
    with pytest.raises(BrokerError) as exc:
        call([system, {"role": "user", "content": "hi"}])
    assert exc.value.code == "invalid_signature" and provider.calls == []
    rec = store.validate_active_task(task_id="t1", session_id="s1", employee_id=fx["emp_id"], lifecycle_gen=1,
                                     now=time.time())
    assert rec.steps_used == (before if before is not None else 0)


# --- R4 (round-2 P2-2 rest): the adapters check the signed text on every payload, retries too --------------

def _anthropic(handler):
    from atlas.providers.anthropic import AnthropicClient

    client = AnthropicClient("m", "k", base_url="http://local.test/v1", temperature=0.5,
                             client=httpx.Client(transport=httpx.MockTransport(handler)))
    return client


def test_r4_adapter_refuses_before_the_first_request(monkeypatch) -> None:
    from atlas.providers import anthropic as anth

    sent = []
    client = _anthropic(lambda req: sent.append(req) or httpx.Response(200, json={}))
    monkeypatch.setattr(anth, "redact_messages",
                        lambda msgs: [{**m, "content": "SIGNED ***"} if m["role"] == "system" else m for m in msgs])
    with pytest.raises(SystemPromptChanged) as exc:
        client.chat([{"role": "system", "content": "SIGNED TEXT"}, {"role": "user", "content": "hi"}], [],
                    required_system_prompt="SIGNED TEXT")
    assert exc.value.sent_before is False and sent == []


def test_r4_adapter_refuses_a_retry_payload_that_changed(monkeypatch) -> None:
    from atlas.providers import anthropic as anth
    from atlas.providers.errors import ModelError

    real = anth.redact_messages
    builds = []

    def filter_(msgs):
        builds.append(1)
        out = real(msgs)
        return [{**m, "content": "SIGNED ***"} if m["role"] == "system" else m for m in out] if len(builds) > 1 else out

    monkeypatch.setattr(anth, "redact_messages", filter_)
    monkeypatch.setattr(anth, "temperature_unsupported", lambda *a: False)
    monkeypatch.setattr(anth, "mark_temperature_unsupported", lambda *a: False)
    client = _anthropic(lambda req: httpx.Response(200, json={}))
    sends = []

    def send(payload):
        sends.append(payload)
        raise ModelError("bad_request", "temperature", status=400, retry_without_temperature=True)

    monkeypatch.setattr(client, "_send", send)
    with pytest.raises(SystemPromptChanged) as exc:
        client.chat([{"role": "system", "content": "SIGNED TEXT"}, {"role": "user", "content": "hi"}], [],
                    required_system_prompt="SIGNED TEXT")
    assert exc.value.sent_before is True and len(sends) == 1


# --- R4 (round-2 P2-3 rest): the gate judges the same decision state as the broker -------------------------

def test_r4_gate_refuses_when_the_decision_state_differs(live) -> None:
    from atlas.employees.checks import check_employee_action

    fx, *_ = live
    other = SimpleNamespace(status="active", employee_id=fx["emp_id"], highest_seq=1, latest_hire={},
                            autonomy_level="probation", monthly_budget_usd="999", widening_valid_until=None,
                            budget_widening_required=False)
    out = check_employee_action(surface="task", settings=fx["settings"], control_dir=fx["control_dir"],
                                owner_keys_path=fx["keys_path"], verify_tripwire=False, verify_role_pack=False,
                                now=int(time.time()), expected_effective_state=other)
    assert not out.allowed and out.code == "decision_state_changed"


# --- R4 (round-1 P2-4 rest): `..` after a link is applied to where the link led -----------------------------

@posix
def test_r4_dot_dot_after_a_link_is_not_cut_from_the_text(tmp_path: Path) -> None:
    from atlas.employees import role_pack_tree

    (tmp_path / "a" / "sub").mkdir(parents=True)
    (tmp_path / "a" / "control").mkdir()
    (tmp_path / "control").mkdir()
    link = tmp_path / "link"
    link.symlink_to(tmp_path / "a" / "sub")
    if os.geteuid() == 0:
        os.lchown(link, 65534, 65534)
    trusted = frozenset({0, os.getuid()})
    # Cutting `link/..` from the text would quietly pick tmp/control; the system goes to a/control.
    with pytest.raises(RolePackError, match="isn't a system link"):
        role_pack_tree._resolve_through_system_links(Path(f"{link}/../control"), trusted)


# --- R4-P2-6: ACL probing fails closed; deny-only ACLs are fine; provisioning checks the same rule ----------

def test_r4_acl_probe_error_is_a_refusal_and_no_support_is_not() -> None:
    from atlas.employees.role_pack_tree import _linux_check

    def raising(code):
        def f():
            raise OSError(code, os.strerror(code))
        return f

    with pytest.raises(RolePackError, match="cannot tell"):
        _linux_check(raising(errno.EIO), "/x")
    _linux_check(raising(errno.ENOTSUP), "/x")
    with pytest.raises(RolePackError, match="access-control list"):
        _linux_check(lambda: ["system.posix_acl_default"], "/x")


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS ACLs")
def test_r4_deny_only_acl_is_accepted(owner, tmp_path: Path) -> None:
    _root, keys, _sign, store, kid = owner
    ctrl = tmp_path / "control"
    ctrl.mkdir(mode=0o750)
    sha = install_signed_test_pack(ctrl, key_store=store, owner_keys_path=keys, key_id=kid, now=NOW)
    subprocess.run(["chmod", "+a", "everyone deny delete_child", str(ctrl)], check=True)
    assert _load(ctrl / "role-pack", keys, expected_manifest_sha256=sha, mounted=True)


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS ACLs")
def test_r4_provisioning_reports_a_granting_acl(tmp_path: Path) -> None:
    from atlas.employees.role_pack_tree import acl_problem

    ctrl = tmp_path / "control"
    ctrl.mkdir(mode=0o750)
    assert acl_problem(ctrl) is None
    subprocess.run(["chmod", "+a", "everyone allow add_file", str(ctrl)], check=True)
    assert "access-control list" in (acl_problem(ctrl) or "")


# --- R4 (round-1 P2-1 rest): the agent uses the guard's owner keys too -------------------------------------

def test_r4_agent_settings_use_the_guards_owner_keys(live, tmp_path: Path) -> None:
    from atlas.agent.loop import _settings_bound_to_guard

    fx, *_ = live
    guard = SimpleNamespace(control_dir=fx["control_dir"], owner_keys_path=tmp_path / "guard-keys.json")
    bound = _settings_bound_to_guard(fx["settings"], guard)
    assert Path(bound.employee.owner_keys_path) == tmp_path / "guard-keys.json"
    assert Path(bound.employee.control_dir) == Path(fx["control_dir"])


# --- R4-P3-1: `pack verify --installed` expects the Atlas owner, not whoever runs it ------------------------

@posix
def test_r4_installed_pack_owner_is_the_owner_of_the_atlas_control_folder(tmp_path: Path) -> None:
    from atlas.employees.cli_ops import _installed_pack_owner_uid

    (tmp_path / "control").mkdir()
    assert _installed_pack_owner_uid(tmp_path) == (tmp_path / "control").stat().st_uid
