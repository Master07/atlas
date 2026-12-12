"""Shared cross-builder protocols and immutable reply types for Atlas employees."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any, Protocol, runtime_checkable


_IMMUTABLE_SCALARS = (type(None), bool, int, float, str, bytes)


def _freeze(value: Any) -> Any:
    """Recursively copy and freeze supported nested containers into read-only structures."""
    if type(value) in _IMMUTABLE_SCALARS:
        return value
    if isinstance(value, (bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, Mapping):
        frozen: dict[Any, Any] = {}
        for k, v in value.items():
            if type(k) not in _IMMUTABLE_SCALARS:
                raise TypeError(
                    f"Unsupported mapping key type for immutable contract payload: {type(k).__name__}"
                )
            frozen[k] = _freeze(v)
        return MappingProxyType(frozen)
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(item) for item in value)
    if isinstance(value, (set, frozenset)):
        return frozenset(_freeze(item) for item in value)
    raise TypeError(f"Unsupported value type for immutable contract payload: {type(value).__name__}")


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
    """Quiesce, seal, revoke leases, and clean up owner-owned mirrors for offboarding."""

    def quiesce_and_seal(self, employee_id: str, frozen_plan: dict[str, Any]) -> OffboardHookResult:
        """Idempotently prepare the broker for Step 5 export and Step 6 wipe.

        Must run before ``revoke_all_leases`` and before Step 5 export. Implementations must:
        1. acquire only the short ``state_lock`` to close broker admission and bump ``lifecycle_gen``;
        2. cancel and drain all in-flight model and connector calls without blocking on network I/O;
        3. settle final or conservative interrupted usage before export; and
        4. set ``offboarding_sealed = True`` so late callbacks can never recreate ``control/usage/``.
        """
        ...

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
        return OffboardHookResult(ok=True, detail="noop")

    def verify_removed(self, frozen_plan: dict[str, Any]) -> OffboardHookResult:
        return OffboardHookResult(ok=True, detail="noop")


class _NoopBrokerHook:
    def quiesce_and_seal(self, employee_id: str, frozen_plan: dict[str, Any]) -> OffboardHookResult:
        return OffboardHookResult(ok=True, detail="noop")

    def revoke_all_leases(self, employee_id: str, frozen_plan: dict[str, Any]) -> OffboardHookResult:
        return OffboardHookResult(ok=True, detail="noop")

    def remove_mirrors(self, employee_id: str, frozen_plan: dict[str, Any]) -> OffboardHookResult:
        return OffboardHookResult(ok=True, detail="noop")


class _NoopSigningHook:
    def sign_offboard_certificate(
        self, employee_id: str, certificate: dict[str, Any]
    ) -> OffboardHookResult:
        return OffboardHookResult(ok=True, detail="noop")


class _NoopAccountHook:
    def prepare_removal_commands(self, frozen_plan: dict[str, Any]) -> tuple[str, ...]:
        return ()

    def verify_removed(self, frozen_plan: dict[str, Any]) -> OffboardHookResult:
        return OffboardHookResult(ok=True, detail="noop")


@dataclass(frozen=True)
class OffboardHooks:
    """Injected seams decoupling L2 offboarding from E2/E3 service, broker, signing, and OS hooks."""

    service_hook: ServiceHook
    broker_hook: BrokerHook
    signing_hook: SigningHook
    account_hook: AccountHook

    @classmethod
    def noop(cls) -> OffboardHooks:
        """Return explicit no-op hooks for tests and stubs.

        Real single-install E1 offboarding must wire ``service_hook`` to ``atlas.service``.
        """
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
    """Normalized, deeply immutable model reply returned across the owner broker boundary."""

    text: str
    tool_calls: tuple[Mapping[str, Any], ...] = ()
    usage: Mapping[str, Any] | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "tool_calls", _freeze(tuple(self.tool_calls)))
        if self.usage is not None:
            if not isinstance(self.usage, Mapping):
                raise TypeError(
                    f"BrokerModelReply.usage must be a mapping or None, got {type(self.usage).__name__}"
                )
            object.__setattr__(self, "usage", _freeze(self.usage))


@dataclass(frozen=True)
class BrokerConnectorReply:
    """Normalized, deeply immutable connector execution reply returned across the owner broker boundary."""

    ok: bool
    status: str
    lease_id: str = ""
    ref: str = ""
    url: str = ""
    verified_401: bool = False
    payload: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}))

    def __post_init__(self) -> None:
        if not isinstance(self.payload, Mapping):
            raise TypeError(
                f"BrokerConnectorReply.payload must be a mapping, got {type(self.payload).__name__}"
            )
        object.__setattr__(self, "payload", _freeze(self.payload))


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

    def __post_init__(self) -> None:
        if not isinstance(self.data, (bytes, bytearray, memoryview)):
            raise TypeError(
                f"DisplayFrame.data must be bytes-like, got {type(self.data).__name__}"
            )
        if type(self.data) is not bytes:
            object.__setattr__(self, "data", bytes(self.data))


@runtime_checkable
class DisplaySession(Protocol):
    """Transport-neutral screen seam for future screen-needing roles (VM, Xvfb, or remote host)."""

    def snapshot(self) -> DisplayFrame: ...

    def take_over(self) -> None: ...

    def hand_back(self) -> None: ...

    def close(self) -> None: ...


# --- E6 contract (docs/handoff/E6_CONTRACT.md) ---------------------------------------------------
#: Every final outcome an employee task can record (JUNO_ROLE_PACK.md §8).
TASK_OUTCOMES: tuple[str, ...] = (
    "draft_pr_opened",
    "p6_owner_accepted",
    "waiting_on_lead",
    "waiting_on_owner",
    "refused_intake",
    "denied_by_owner",
    "stopped",
    "failed",
)
#: The only outcomes that count toward the 20 real probation tasks (owner decision 6), and only on
#: a real repository: practice-repository and evaluation tasks never count.
COUNTED_OUTCOMES: frozenset[str] = frozenset({"draft_pr_opened", "p6_owner_accepted"})
