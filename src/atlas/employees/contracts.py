"""Shared cross-builder protocols and immutable reply types for Atlas employees."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol, runtime_checkable


@dataclass(frozen=True)
class OffboardHookResult:
    """Outcome of a single offboarding hook call."""

    ok: bool
    detail: str = ""
    items: tuple[str, ...] = ()


@runtime_checkable
class ServiceHook(Protocol):
    """Stop, unload, and verify removal of employee background services."""

    def stop_and_unload(self, frozen_plan: dict[str, Any]) -> OffboardHookResult: ...

    def verify_removed(self, frozen_plan: dict[str, Any]) -> OffboardHookResult: ...


@runtime_checkable
class BrokerHook(Protocol):
    """Revoke broker-held leases and clean up owner-owned repository mirrors."""

    def revoke_all_leases(self, employee_id: str, frozen_plan: dict[str, Any]) -> OffboardHookResult: ...

    def remove_mirrors(self, employee_id: str, frozen_plan: dict[str, Any]) -> OffboardHookResult: ...


@runtime_checkable
class SigningHook(Protocol):
    """Sign the offboarding certificate and record the retired employee tombstone."""

    def sign_offboard_certificate(
        self, employee_id: str, certificate: dict[str, Any]
    ) -> OffboardHookResult: ...


@runtime_checkable
class AccountHook(Protocol):
    """Prepare OS-account cleanup commands and verify account/directory removal."""

    def prepare_removal_commands(self, frozen_plan: dict[str, Any]) -> tuple[str, ...]: ...

    def verify_removed(self, frozen_plan: dict[str, Any]) -> OffboardHookResult: ...


class _NoopServiceHook:
    def stop_and_unload(self, frozen_plan: dict[str, Any]) -> OffboardHookResult:
        return OffboardHookResult(ok=True, detail="single-install no-op")

    def verify_removed(self, frozen_plan: dict[str, Any]) -> OffboardHookResult:
        return OffboardHookResult(ok=True, detail="single-install no-op")


class _NoopBrokerHook:
    def revoke_all_leases(self, employee_id: str, frozen_plan: dict[str, Any]) -> OffboardHookResult:
        return OffboardHookResult(ok=True, detail="single-install no-op")

    def remove_mirrors(self, employee_id: str, frozen_plan: dict[str, Any]) -> OffboardHookResult:
        return OffboardHookResult(ok=True, detail="single-install no-op")


class _NoopSigningHook:
    def sign_offboard_certificate(
        self, employee_id: str, certificate: dict[str, Any]
    ) -> OffboardHookResult:
        return OffboardHookResult(ok=True, detail="single-install no-op")


class _NoopAccountHook:
    def prepare_removal_commands(self, frozen_plan: dict[str, Any]) -> tuple[str, ...]:
        return ()

    def verify_removed(self, frozen_plan: dict[str, Any]) -> OffboardHookResult:
        return OffboardHookResult(ok=True, detail="single-install no-op")


@dataclass(frozen=True)
class OffboardHooks:
    """Injected seams decoupling L2 offboarding from E2/E3 service, broker, signing, and OS hooks."""

    service_hook: ServiceHook
    broker_hook: BrokerHook
    signing_hook: SigningHook
    account_hook: AccountHook

    @classmethod
    def single_install_defaults(cls) -> OffboardHooks:
        """Return explicit no-op hooks for single-install offboarding."""
        return cls(
            service_hook=_NoopServiceHook(),
            broker_hook=_NoopBrokerHook(),
            signing_hook=_NoopSigningHook(),
            account_hook=_NoopAccountHook(),
        )


@dataclass(frozen=True)
class VerificationResult:
    """Outcome of verifying one signed envelope or an ordered decision chain."""

    ok: bool
    code: str = "ok"
    detail: str = ""
    highest_seq: int = 0


@runtime_checkable
class SigningVerifier(Protocol):
    """Verify owner-signed decision envelopes and hash chains."""

    def owner_keys_path(self) -> Path: ...

    def verify_envelope(
        self, envelope: dict[str, Any], *, now: int | None = None
    ) -> VerificationResult: ...

    def verify_chain(
        self, envelopes: list[dict[str, Any]], *, now: int | None = None
    ) -> VerificationResult: ...


@dataclass(frozen=True)
class BrokerModelReply:
    """Normalized model reply returned across the owner broker boundary."""

    text: str
    tool_calls: tuple[dict[str, Any], ...] = ()
    usage: dict[str, Any] | None = None


@dataclass(frozen=True)
class BrokerConnectorReply:
    """Normalized connector execution reply returned across the owner broker boundary."""

    ok: bool
    status: str
    lease_id: str = ""
    ref: str = ""
    url: str = ""
    verified_401: bool = False
    payload: dict[str, Any] = field(default_factory=dict)


@runtime_checkable
class BrokerClient(Protocol):
    """Client seam used by employees and connectors to call the owner-side broker."""

    def proxy_model_call(
        self,
        *,
        task_id: str,
        session_id: str,
        lifecycle_gen: int,
        source: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> BrokerModelReply: ...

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
    ) -> BrokerConnectorReply: ...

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
    ) -> BrokerConnectorReply: ...

    def revoke_task_leases(self, *, employee_id: str, task_id: str) -> OffboardHookResult: ...


@dataclass(frozen=True)
class DisplayFrame:
    """Snapshot frame returned by a transport-neutral display session."""

    width: int
    height: int
    media_type: str
    data: bytes


@runtime_checkable
class DisplaySession(Protocol):
    """Transport-neutral screen seam for future screen-needing roles (VM, Xvfb, or remote host)."""

    def snapshot(self) -> DisplayFrame: ...

    def take_over(self) -> None: ...

    def hand_back(self) -> None: ...

    def close(self) -> None: ...
