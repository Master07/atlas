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


def test_single_install_offboard_hooks_satisfy_protocols() -> None:
    hooks = OffboardHooks.single_install_defaults()
    assert isinstance(hooks.service_hook, ServiceHook)
    assert isinstance(hooks.broker_hook, BrokerHook)
    assert isinstance(hooks.signing_hook, SigningHook)
    assert isinstance(hooks.account_hook, AccountHook)

    plan = {"employee": "juno"}
    assert hooks.service_hook.stop_and_unload(plan) == OffboardHookResult(
        ok=True, detail="single-install no-op"
    )
    assert hooks.service_hook.verify_removed(plan).ok is True
    assert hooks.broker_hook.revoke_all_leases("emp_1", plan).ok is True
    assert hooks.broker_hook.remove_mirrors("emp_1", plan).ok is True
    assert hooks.signing_hook.sign_offboard_certificate("emp_1", {"seq": 1}).ok is True
    assert hooks.account_hook.prepare_removal_commands(plan) == ()
    assert hooks.account_hook.verify_removed(plan).ok is True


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

    c_reply = BrokerConnectorReply(ok=True, status="ok")
    assert c_reply.lease_id == ""
    assert c_reply.verified_401 is False
    assert c_reply.payload == {}
    with pytest.raises(FrozenInstanceError):
        c_reply.ok = False  # type: ignore[misc]

    frame = DisplayFrame(width=1, height=1, media_type="image/png", data=b"")
    with pytest.raises(FrozenInstanceError):
        frame.width = 2  # type: ignore[misc]
