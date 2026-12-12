"""E7 review round 3: regression tests for the findings fixed after the third outside review.

Hire recovery (R3-P1-1, R3-P1-2, R3-P2-1, R3-P2-2) is covered in test_e7_review_round2.py, next to the
recovery tests it replaced.
"""
from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from atlas.broker import BrokerError
from atlas.employees.role_pack import RolePackError
from atlas.providers.base import ToolCall
from role_pack_support import install_signed_test_pack
from test_e7_review_round1 import NOW, _load, owner  # noqa: F401 (fixture)
from test_e7_role_pack_broker import live  # noqa: F401 (fixture)

posix = pytest.mark.skipif(os.name != "posix", reason="POSIX files")


def _call(cid: str = "c1"):
    return ToolCall(id=cid, name="fs_read", arguments={})


# --- R3-P2-3: tool history a provider can't take is refused before dispatch ------------------------------

@pytest.mark.parametrize(
    "history",
    [
        # a call with only an id (the adapters need a name and arguments)
        [{"role": "assistant", "content": "", "tool_calls": [{"id": "t"}]},
         {"role": "tool", "tool_call_id": "t", "content": "x"}],
        # a result answered twice, after another turn
        [{"role": "assistant", "content": "", "tool_calls": [_call()]},
         {"role": "tool", "tool_call_id": "c1", "content": "x"},
         {"role": "user", "content": "go on"},
         {"role": "tool", "tool_call_id": "c1", "content": "x again"}],
        # a result arriving late, after another message
        [{"role": "assistant", "content": "", "tool_calls": [_call()]},
         {"role": "user", "content": "meanwhile"},
         {"role": "tool", "tool_call_id": "c1", "content": "x"}],
        # a call never answered
        [{"role": "assistant", "content": "", "tool_calls": [_call()]}],
        # the same id used by two calls
        [{"role": "assistant", "content": "", "tool_calls": [_call(), _call()]},
         {"role": "tool", "tool_call_id": "c1", "content": "x"}],
    ],
)
def test_r3_p2_3_tool_history_a_provider_cannot_take_is_refused(live, history) -> None:
    _fx, provider, system, call = live
    with pytest.raises(BrokerError) as exc:
        call([system, {"role": "user", "content": "hi"}, *history])
    assert exc.value.code == "bad_request"
    assert provider.calls == []


def test_r3_p2_3_dict_tool_calls_reach_the_provider_as_tool_calls(live) -> None:
    _fx, provider, system, call = live
    call([system, {"role": "user", "content": "hi"},
          {"role": "assistant", "content": "", "tool_calls": [{"id": "c1", "name": "fs_read", "arguments": {"p": 1}}]},
          {"role": "tool", "tool_call_id": "c1", "content": "x"}])
    sent = provider.calls[0][2]["tool_calls"][0]
    assert isinstance(sent, ToolCall) and (sent.id, sent.name, sent.arguments) == ("c1", "fs_read", {"p": 1})


# --- R3-P2-4: the secret filter is checked again right before sending -------------------------------------

def test_r3_p2_4_secret_registered_by_the_provider_client_stops_the_send(live, monkeypatch) -> None:
    from atlas.broker import broker as broker_mod

    _fx, provider, system, call = live
    word = system["content"].split()[5]
    real = broker_mod.redact_messages
    calls = []

    def filter_(msgs):
        # Calls 1-2 run before the provider client is built (the request check, then the outgoing copy);
        # from call 3 on, the client has registered a secret that matches signed text.
        calls.append(1)
        out = real(msgs)
        return [{**m, "content": str(m.get("content", "")).replace(word, "***")} for m in out] if len(calls) > 2 else out

    monkeypatch.setattr(broker_mod, "redact_messages", filter_)
    with pytest.raises(BrokerError) as exc:
        call([system, {"role": "user", "content": "hi"}])
    assert exc.value.code == "invalid_signature" and "secret filter" in str(exc.value)
    assert provider.calls == []


# --- R3-P2-3 (round-2 P2-3 rest): the broker's gate must see the same whole hire ---------------------------

def test_r3_gate_refuses_a_different_hire_record_with_the_same_pack(live) -> None:
    from atlas.employees.checks import check_employee_action
    from atlas.employees.signing import DecisionVerifier

    fx, *_ = live
    res, chain = DecisionVerifier(fx["keys_path"]).load_and_verify_decisions_file(fx["decisions_path"],
                                                                                  now=int(time.time()))
    hire = [e for e in chain if e.get("kind") == "hire"][-1]
    common = dict(surface="task", settings=fx["settings"], control_dir=fx["control_dir"],
                  owner_keys_path=fx["keys_path"], verify_tripwire=False, verify_role_pack=False,
                  now=int(time.time()))
    assert check_employee_action(expected_latest_hire=hire, **common).code != "role_pack_mismatch"
    other = {**hire, "payload": {**hire["payload"], "monthly_budget_usd": "999.00"}}
    out = check_employee_action(expected_latest_hire=other, **common)
    assert not out.allowed and out.code == "role_pack_mismatch"


# --- R3 P2-5 (round-1 P2-5 rest): special mode bits and ACLs on the control folder -------------------------

@posix
def test_r3_setgid_control_folder_is_refused(owner, tmp_path: Path) -> None:
    _root, keys, _sign, store, kid = owner
    ctrl = tmp_path / "control"
    ctrl.mkdir(mode=0o750)
    sha = install_signed_test_pack(ctrl, key_store=store, owner_keys_path=keys, key_id=kid, now=NOW)
    ctrl.chmod(0o2750)
    if not ctrl.stat().st_mode & 0o2000:
        pytest.skip("this file system drops the setgid bit")
    with pytest.raises(RolePackError, match="at most 0o750"):
        _load(ctrl / "role-pack", keys, expected_manifest_sha256=sha, mounted=True)


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS ACLs")
def test_r3_control_folder_with_an_acl_is_refused(owner, tmp_path: Path) -> None:
    _root, keys, _sign, store, kid = owner
    ctrl = tmp_path / "control"
    ctrl.mkdir(mode=0o750)
    sha = install_signed_test_pack(ctrl, key_store=store, owner_keys_path=keys, key_id=kid, now=NOW)
    subprocess.run(["chmod", "+a", "everyone allow add_file", str(ctrl)], check=True)
    with pytest.raises(RolePackError, match="access-control list"):
        _load(ctrl / "role-pack", keys, expected_manifest_sha256=sha, mounted=True)


# --- R3 P2-5 (link expansion): a link inside a system link's target is judged too --------------------------

def test_r3_link_inside_a_followed_link_target_is_judged(monkeypatch, tmp_path: Path) -> None:
    from atlas.employees import role_pack_tree

    real_lstat, real_stat, real_readlink = os.lstat, os.stat, os.readlink
    sys_link, inner = Path("/sys-link"), Path("/target/inner")

    class St:
        def __init__(self, mode, uid):
            self.st_mode, self.st_uid = mode, uid

    def lstat(p):
        p = Path(p)
        if p == sys_link:
            return St(0o120777, 0)          # a root-owned link: allowed
        if p == inner:
            return St(0o120777, 501)        # a link inside its target, owned by someone else
        if p in (Path("/target"),):
            return St(0o040755, 0)
        return real_lstat(p)

    monkeypatch.setattr(role_pack_tree.os, "lstat", lstat)
    monkeypatch.setattr(role_pack_tree.os, "stat", lambda p, *a, **k: St(0o040755, 0) if Path(p) in (Path("/"), Path("/target")) else real_stat(p, *a, **k))
    monkeypatch.setattr(role_pack_tree.os, "readlink",
                        lambda p: "/target" if Path(p) == sys_link else ("/elsewhere" if Path(p) == inner else real_readlink(p)))
    with pytest.raises(RolePackError, match="isn't a system link"):
        role_pack_tree._resolve_through_system_links(Path("/sys-link/inner/control"))


# --- R3-P3-2: the hire lock fails closed where it can't lock -----------------------------------------------

def test_r3_p3_2_hire_lock_fails_closed_without_file_locking(monkeypatch, tmp_path: Path) -> None:
    import builtins

    from atlas.employees.hire_attempt import hire_lock

    real_import = builtins.__import__

    def no_fcntl(name, *a, **k):
        if name == "fcntl":
            raise ImportError("no fcntl")
        return real_import(name, *a, **k)

    monkeypatch.setattr(builtins, "__import__", no_fcntl)
    with pytest.raises(OSError, match="macOS or Linux"):
        with hire_lock(tmp_path, "juno"):
            pass


# --- R3 P3-2 (round-2 P3-2 rest): `emp pack verify --installed` checks the owner ---------------------------

@posix
def test_r3_pack_verify_installed_checks_the_owner(owner, tmp_path: Path, monkeypatch) -> None:
    from atlas.employees import cli_ops

    _root, keys, _sign, store, kid = owner
    base = tmp_path / "base"
    (base / "trust").mkdir(parents=True)
    (base / "control").mkdir()  # the Atlas owner's control folder names the owner
    os.replace(keys, base / "trust" / "owner-keys.json")
    keys = base / "trust" / "owner-keys.json"
    ctrl = tmp_path / "emp" / "control"
    install_signed_test_pack(ctrl, key_store=store, owner_keys_path=keys, key_id=kid, now=NOW)
    from atlas.employees import role_pack

    seen: dict = {}
    real = role_pack.verify_and_load_role_pack

    def spy(*a, **k):
        seen.update(k)
        return real(*a, **k)

    monkeypatch.setattr(role_pack, "verify_and_load_role_pack", spy)
    assert cli_ops.emp_pack_verify(pack_dir=ctrl / "role-pack", base_dir=base, now=NOW + 10)["installed"]
    assert seen["expected_owner_uid"] == os.geteuid() and seen["mounted"] is True
    cli_ops.emp_pack_verify(pack_dir=ctrl / "role-pack", base_dir=base, now=NOW + 10, installed=False)
    assert seen["expected_owner_uid"] is None and seen["mounted"] is False
