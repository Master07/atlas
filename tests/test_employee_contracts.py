from __future__ import annotations

from dataclasses import FrozenInstanceError
from pathlib import Path
from typing import Any

import pytest

from atlas.employees import (
    AccountHook,
    BrokerClient,
    BrokerConnectorReply,
    BrokerHook,
    BrokerModelReply,
    DisplayFrame,
    DisplaySession,
    OffboardHookResult,
    OffboardHooks,
    ServiceHook,
    SigningHook,
    SigningVerifier,
    VerificationResult,
)


class _StubSigningVerifier:
    def owner_keys_path(self) -> Path:
        return Path("/Library/Atlas/trust/owner-keys.json")

    def verify_envelope(
        self, envelope: dict[str, Any], *, now: int | None = None
    ) -> VerificationResult:
        return VerificationResult(ok=True, highest_seq=int(envelope.get("seq", 1)))

    def verify_chain(
        self, envelopes: list[dict[str, Any]], *, now: int | None = None
    ) -> VerificationResult:
        return VerificationResult(ok=True, highest_seq=len(envelopes))


class _StubBrokerClient:
    def proxy_model_call(
        self,
        *,
        task_id: str,
        session_id: str,
        lifecycle_gen: int,
        source: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> BrokerModelReply:
        return BrokerModelReply(text="ok")

    def connector_call(
        self,
        *,
        task_id: str,
        session_id: str,
        lifecycle_gen: int,
        connector: str,
        action: str,
        repo: str,
        payload: dict[str, Any],
    ) -> BrokerConnectorReply:
        return BrokerConnectorReply(ok=True, status="done")

    def push_bundle(
        self,
        *,
        task_id: str,
        session_id: str,
        lifecycle_gen: int,
        repo: str,
        branch: str,
        bundle_path: Path,
        bundle_sha256: str,
    ) -> BrokerConnectorReply:
        return BrokerConnectorReply(ok=True, status="pushed", verified_401=True)

    def revoke_task_leases(self, *, employee_id: str, task_id: str) -> OffboardHookResult:
        return OffboardHookResult(ok=True, detail="revoked")


class _StubDisplaySession:
    def snapshot(self) -> DisplayFrame:
        return DisplayFrame(width=1280, height=800, media_type="image/png", data=b"png")

    def take_over(self) -> None:
        pass

    def hand_back(self) -> None:
        pass

    def close(self) -> None:
        pass


class _OrderedBrokerHook:
    """Test double verifying quiesce/drain/seal ordering and fail-closed stopping."""

    def __init__(self, *, fail_quiesce: bool = False) -> None:
        self.fail_quiesce = fail_quiesce
        self.in_flight = 1
        self.sealed = False
        self.events: list[str] = []

    def quiesce_and_seal(self, employee_id: str, frozen_plan: dict[str, Any]) -> OffboardHookResult:
        self.events.append("quiesce_start")
        if self.fail_quiesce:
            return OffboardHookResult(ok=False, detail="in-flight call failed to drain")
        self.in_flight = 0
        self.sealed = True
        self.events.append("sealed")
        return OffboardHookResult(ok=True, detail="drained and sealed")

    def revoke_all_leases(self, employee_id: str, frozen_plan: dict[str, Any]) -> OffboardHookResult:
        assert self.sealed is True
        self.events.append("revoked")
        return OffboardHookResult(ok=True)

    def remove_mirrors(self, employee_id: str, frozen_plan: dict[str, Any]) -> OffboardHookResult:
        assert self.sealed is True
        self.events.append("mirrors_removed")
        return OffboardHookResult(ok=True)


def test_noop_offboard_hooks_satisfy_protocols() -> None:
    hooks = OffboardHooks.noop()
    assert isinstance(hooks.service_hook, ServiceHook)
    assert isinstance(hooks.broker_hook, BrokerHook)
    assert isinstance(hooks.signing_hook, SigningHook)
    assert isinstance(hooks.account_hook, AccountHook)

    plan = {"employee": "juno"}
    assert hooks.service_hook.stop_and_unload(plan) == OffboardHookResult(ok=True, detail="noop")
    assert hooks.service_hook.verify_removed(plan).ok is True
    assert hooks.broker_hook.quiesce_and_seal("emp_1", plan).ok is True
    assert hooks.broker_hook.revoke_all_leases("emp_1", plan).ok is True
    assert hooks.broker_hook.remove_mirrors("emp_1", plan).ok is True
    assert hooks.signing_hook.sign_offboard_certificate("emp_1", {"seq": 1}).ok is True
    assert hooks.account_hook.prepare_removal_commands(plan) == ()
    assert hooks.account_hook.verify_removed(plan).ok is True


def test_broker_hook_quiesce_and_seal_ordering_and_fail_closed() -> None:
    hook = _OrderedBrokerHook()
    assert isinstance(hook, BrokerHook)
    plan = {"employee_id": "emp_1"}

    assert hook.quiesce_and_seal("emp_1", plan).ok is True
    assert hook.in_flight == 0
    assert hook.sealed is True
    assert hook.revoke_all_leases("emp_1", plan).ok is True
    assert hook.remove_mirrors("emp_1", plan).ok is True
    assert hook.events == ["quiesce_start", "sealed", "revoked", "mirrors_removed"]

    failing = _OrderedBrokerHook(fail_quiesce=True)
    res = failing.quiesce_and_seal("emp_1", plan)
    assert res.ok is False
    assert failing.sealed is False
    with pytest.raises(AssertionError):
        failing.revoke_all_leases("emp_1", plan)


def test_runtime_checkable_protocols_accept_stub_implementations() -> None:
    verifier = _StubSigningVerifier()
    broker = _StubBrokerClient()
    display = _StubDisplaySession()

    assert isinstance(verifier, SigningVerifier)
    assert isinstance(broker, BrokerClient)
    assert isinstance(display, DisplaySession)

    assert verifier.owner_keys_path().name == "owner-keys.json"
    assert verifier.verify_envelope({"seq": 3}).highest_seq == 3
    assert verifier.verify_chain([{"seq": 1}, {"seq": 2}]).highest_seq == 2
    assert broker.proxy_model_call(
        task_id="t1",
        session_id="s1",
        lifecycle_gen=1,
        source="worker",
        messages=[],
        tools=[],
    ) == BrokerModelReply(text="ok")
    assert broker.push_bundle(
        task_id="t1",
        session_id="s1",
        lifecycle_gen=1,
        repo="acme/repo",
        branch="atlas/juno/482",
        bundle_path=Path("/tmp/x.bundle"),
        bundle_sha256="a" * 64,
    ).verified_401 is True
    assert display.snapshot().width == 1280


def test_contract_dataclasses_are_frozen_and_have_clean_defaults() -> None:
    res = OffboardHookResult(ok=True)
    assert res.detail == ""
    assert res.items == ()
    with pytest.raises(FrozenInstanceError):
        res.ok = False  # type: ignore[misc]

    ver = VerificationResult(ok=False, code="invalid_signature", detail="bad sig")
    assert ver.highest_seq == 0
    with pytest.raises(FrozenInstanceError):
        ver.ok = True  # type: ignore[misc]

    m_reply = BrokerModelReply(text="hi")
    assert m_reply.tool_calls == ()
    assert m_reply.usage is None
    with pytest.raises(FrozenInstanceError):
        m_reply.text = "bye"  # type: ignore[misc]

    c_reply1 = BrokerConnectorReply(ok=True, status="ok")
    c_reply2 = BrokerConnectorReply(ok=True, status="ok")
    assert c_reply1.lease_id == ""
    assert c_reply1.verified_401 is False
    assert c_reply1.payload == {}
    assert c_reply1.payload is not c_reply2.payload
    with pytest.raises(FrozenInstanceError):
        c_reply1.ok = False  # type: ignore[misc]

    frame = DisplayFrame(width=1, height=1, media_type="image/png", data=bytearray(b"ab"))
    assert frame.data == b"ab"
    assert isinstance(frame.data, bytes)
    with pytest.raises(FrozenInstanceError):
        frame.width = 2  # type: ignore[misc]


def test_reply_nested_containers_are_copied_and_deeply_immutable() -> None:
    raw_tool_calls = [{"name": "fs_read", "arguments": {"path": "a.py", "lines": [1, 2]}}]
    raw_usage = {"input_tokens": 10, "details": {"cached": 4}}
    raw_payload = {"branch": "atlas/juno/1", "files": ["a.py"], "meta": {"ok": True}}

    m_reply = BrokerModelReply(text="done", tool_calls=raw_tool_calls, usage=raw_usage)  # type: ignore[arg-type]
    c_reply = BrokerConnectorReply(ok=True, status="pushed", payload=raw_payload)

    # Mutate caller-retained aliases after construction.
    raw_tool_calls[0]["arguments"]["path"] = "evil.py"  # type: ignore[index]
    raw_tool_calls[0]["arguments"]["lines"].append(99)  # type: ignore[index]
    raw_usage["details"]["cached"] = 999  # type: ignore[index]
    raw_payload["files"].append("evil.py")  # type: ignore[attr-defined]
    raw_payload["meta"]["ok"] = False  # type: ignore[index]

    assert m_reply.tool_calls[0]["arguments"]["path"] == "a.py"
    assert m_reply.tool_calls[0]["arguments"]["lines"] == (1, 2)
    assert m_reply.usage is not None
    assert m_reply.usage["details"]["cached"] == 4
    assert c_reply.payload["files"] == ("a.py",)
    assert c_reply.payload["meta"]["ok"] is True

    # Mutating nested mappings directly on the reply must fail.
    with pytest.raises(TypeError):
        m_reply.tool_calls[0]["arguments"] = {}  # type: ignore[index]
    with pytest.raises(TypeError):
        m_reply.tool_calls[0]["arguments"]["path"] = "x"  # type: ignore[index]
    with pytest.raises(TypeError):
        m_reply.usage["details"]["cached"] = 0  # type: ignore[index]
    with pytest.raises(TypeError):
        c_reply.payload["branch"] = "main"  # type: ignore[index]
    with pytest.raises(TypeError):
        c_reply.payload["meta"]["ok"] = False  # type: ignore[index]


def test_reply_and_frame_reject_mutable_objects_and_copy_byte_views() -> None:
    backing_a = bytearray(b"secret")
    backing_b = bytearray(b"chunk")
    backing_frame = bytearray(b"frame")

    c_reply = BrokerConnectorReply(
        ok=True,
        status="ok",
        payload={"raw": memoryview(backing_a), "items": [backing_b]},
    )
    m_reply = BrokerModelReply(
        text="ok",
        tool_calls=({"name": "blob", "data": memoryview(backing_a)},),
        usage={"bytes": memoryview(backing_b)},
    )
    frame = DisplayFrame(
        width=2,
        height=2,
        media_type="image/png",
        data=memoryview(backing_frame),  # type: ignore[arg-type]
    )

    backing_a[:] = b"XXXXXX"
    backing_b[:] = b"YYYYY"
    backing_frame[:] = b"ZZZZZ"

    assert c_reply.payload["raw"] == b"secret"
    assert c_reply.payload["items"] == (b"chunk",)
    assert m_reply.tool_calls[0]["data"] == b"secret"
    assert m_reply.usage is not None
    assert m_reply.usage["bytes"] == b"chunk"
    assert frame.data == b"frame"
    assert type(frame.data) is bytes

    class _CustomBox:
        def __init__(self, value: str) -> None:
            self.value = value

    with pytest.raises(TypeError):
        BrokerConnectorReply(ok=True, status="ok", payload={"obj": _CustomBox("x")})
    with pytest.raises(TypeError):
        BrokerModelReply(text="ok", tool_calls=({"box": _CustomBox("x")},))
    with pytest.raises(TypeError):
        BrokerModelReply(text="ok", usage={"box": _CustomBox("x")})
    with pytest.raises(TypeError):
        BrokerConnectorReply(ok=True, status="ok", payload={("bad", "key"): 1})  # type: ignore[dict-item]
    with pytest.raises(TypeError):
        DisplayFrame(width=1, height=1, media_type="image/png", data="not-bytes")  # type: ignore[arg-type]
