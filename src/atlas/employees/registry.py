"""Owner-owned employee registry, approval ledger, and signed fail-closed suspension store (A1 §§2.2, 4.2, 8.6)."""
from __future__ import annotations

import errno
import hashlib
import json
import os
import stat
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519

from .._filelock import exclusive_lock

from .signing import (
    KeyStore,
    SigningError,
    assert_owner_owned_fd,
    b64u_decode,
    b64u_encode,
    canonical_json_bytes,
    fsync_parent_dir,
    load_owner_keys,
    validate_safe_identifier,
)
from .tripwire import full_fsync, owner_invalidate_suspensions_on_enospc

SUSPENSION_DOMAIN = b"atlas-suspension-v1\n"
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


def _atomic_write_json_mode(
    path: Path,
    obj: dict[str, Any],
    mode: int,
    *,
    write_fn: Callable[[Path, bytes, int], None] | None = None,
) -> None:
    payload = (json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    if write_fn is not None:
        write_fn(path, payload, mode)
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    wrapped = False
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as fh:
            wrapped = True
            fh.write(payload)
            fh.flush()
            full_fsync(fh.fileno())
        os.replace(tmp, path)
        fsync_parent_dir(path)
    except BaseException:
        if not wrapped:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _read_json_nofollow(
    path: Path,
    *,
    expected_owner_uid: int | None = None,
    max_mode: int = 0o640,
) -> dict[str, Any]:
    fd = os.open(path, os.O_RDONLY | _O_NOFOLLOW)
    wrapped = False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size <= 0:
            raise ValueError("empty or non-regular file")
        assert_owner_owned_fd(fd, expected_owner_uid=expected_owner_uid, max_mode=max_mode, path_hint=path)
        with os.fdopen(fd, "r", encoding="utf-8", errors="strict") as fh:
            wrapped = True
            data = json.loads(fh.read())
        if not isinstance(data, dict):
            raise ValueError("expected JSON object")
        return data
    finally:
        if not wrapped:
            try:
                os.close(fd)
            except OSError:
                pass


@dataclass(frozen=True)
class RegistryEntry:
    """One hired employee entry stored in owner-only `/Library/Atlas/control/registry.json`."""

    employee: str
    employee_id: str
    uid: int
    gid: int
    socket_path: str
    root_dir: str
    status: str = "active"  # "active" | "suspended" | "offboarding" | "offboarded"
    role: str = ""
    view_path: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "employee": self.employee,
            "employee_id": self.employee_id,
            "uid": int(self.uid),
            "gid": int(self.gid),
            "socket_path": self.socket_path,
            "root_dir": self.root_dir,
            "status": self.status,
            "role": self.role,
            "view_path": self.view_path or f"/employees/{self.employee}",
        }


class OwnerRegistry:
    """Owner-only registry (`0600`) mapping employee slugs/IDs, OS UIDs, sockets, and statuses."""

    def __init__(self, control_dir: Path) -> None:
        self.control_dir = Path(control_dir)
        self.path = self.control_dir / "registry.json"
        self.volume_pin_path = self.control_dir / "records-volume.json"

    def load(self) -> dict[str, RegistryEntry]:
        if not self.path.exists():
            return {}
        doc = _read_json_nofollow(self.path, max_mode=0o600)
        if doc.get("version") != 1 or not isinstance(doc.get("employees"), dict):
            raise ValueError("corrupt registry.json")
        out: dict[str, RegistryEntry] = {}
        for slug, raw in doc["employees"].items():
            if not isinstance(raw, dict):
                raise ValueError(f"invalid registry entry for {slug!r}")
            out[slug] = RegistryEntry(
                employee=str(raw["employee"]),
                employee_id=str(raw["employee_id"]),
                uid=int(raw["uid"]),
                gid=int(raw["gid"]),
                socket_path=str(raw["socket_path"]),
                root_dir=str(raw["root_dir"]),
                status=str(raw.get("status") or "active"),
                role=str(raw.get("role") or ""),
                view_path=str(raw.get("view_path") or f"/employees/{slug}"),
            )
        return out

    def save(self, entries: dict[str, RegistryEntry]) -> None:
        doc = {"version": 1, "employees": {k: v.to_dict() for k, v in entries.items()}}
        _atomic_write_json_mode(self.path, doc, 0o600)

    def upsert(self, entry: RegistryEntry) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with exclusive_lock(self.path.parent / ".registry.lock"):
            entries = self.load()
            entries[entry.employee] = entry
            self.save(entries)

    def get(self, employee: str) -> RegistryEntry | None:
        return self.load().get(employee)

    def get_by_id(self, employee_id: str) -> RegistryEntry | None:
        for item in self.load().values():
            if item.employee_id == employee_id:
                return item
        return None

    def save_volume_pin(self, volume_uuid: str, records_dir: Path) -> None:
        _atomic_write_json_mode(
            self.volume_pin_path,
            {"version": 1, "volume_uuid": volume_uuid, "records_dir": str(records_dir)},
            0o600,
        )

    def load_volume_pin(self) -> dict[str, Any] | None:
        if not self.volume_pin_path.exists():
            return None
        return _read_json_nofollow(self.volume_pin_path, max_mode=0o600)


def canonical_args_sha256(args: Any) -> str:
    """Deterministic SHA-256 hex digest of sorted-keys canonical JSON arguments (explicitly typed)."""
    try:
        raw = json.dumps(args, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    except TypeError:
        raw = json.dumps(
            {"repr_type": type(args).__name__, "value": str(args)},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


class OwnerApprovalLedger:
    """Owner-only append-only approval resolution ledger (`/Library/Atlas/control/approvals/<name>-ledger.jsonl`, `0600`)."""

    def __init__(self, approvals_dir: Path) -> None:
        self.approvals_dir = Path(approvals_dir)

    def ledger_path(self, employee: str) -> Path:
        if "/" in employee or "\\" in employee or employee in (".", "..") or not employee.strip():
            raise ValueError(f"Invalid employee slug for approval ledger: {employee!r}")
        return self.approvals_dir / f"{employee}-ledger.jsonl"

    def append(
        self,
        *,
        employee: str,
        employee_id: str,
        approval_id: str,
        task_id: str,
        tool: str,
        target: str,
        args: Any,
        decision: str,
        decided_by: str,
        tainted: bool,
        ts: int | None = None,
    ) -> dict[str, Any]:
        """Append one resolved approval record with mode `0600` (owner-only readable)."""
        entry = {
            "ts": int(time.time()) if ts is None else int(ts),
            "approval_id": str(approval_id),
            "employee_id": str(employee_id),
            "task_id": str(task_id),
            "tool": str(tool),
            "target": str(target),
            "args_sha256": canonical_args_sha256(args),
            "decision": str(decision),
            "decided_by": str(decided_by),
            "tainted": bool(tainted),
        }
        p = self.ledger_path(employee)
        p.parent.mkdir(parents=True, exist_ok=True)
        line = (json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
        fd = os.open(p, os.O_WRONLY | os.O_APPEND | os.O_CREAT | _O_NOFOLLOW, 0o600)
        wrapped = False
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as fh:
                wrapped = True
                fh.write(line)
                fh.flush()
                os.fsync(fh.fileno())
        finally:
            if not wrapped:
                try:
                    os.close(fd)
                except OSError:
                    pass
        return entry


@dataclass(frozen=True)
class SignedSuspensionRecord:
    """Signed owner suspension state ("missing means stopped" when unsigned/missing/damaged)."""

    employee: str
    employee_id: str
    suspended: bool
    since: int | None
    reason: str
    by: str
    trigger: str
    count: int
    decision_seq: int
    key_id: str
    signer_kind: str
    signature: str
    history: tuple[dict[str, Any], ...] = field(default_factory=tuple)
    acknowledged_tripwire_hashes: tuple[str, ...] = field(default_factory=tuple)
    fail_closed: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": 1,
            "employee": self.employee,
            "employee_id": self.employee_id,
            "suspended": bool(self.suspended),
            "since": self.since,
            "reason": self.reason,
            "by": self.by,
            "trigger": self.trigger,
            "count": int(self.count),
            "decision_seq": int(self.decision_seq),
            "history": list(self.history),
            "acknowledged_tripwire_hashes": list(self.acknowledged_tripwire_hashes),
            "key_id": self.key_id,
            "signer_kind": self.signer_kind,
            "signature": self.signature,
        }


def _suspension_signed_bytes(doc: dict[str, Any]) -> bytes:
    body = {k: v for k, v in doc.items() if k != "signature"}
    return SUSPENSION_DOMAIN + canonical_json_bytes(body, strip_signature=False)


def sign_suspension_dict(
    *,
    key_store: KeyStore,
    owner_keys_path: Path,
    key_id: str,
    employee: str,
    employee_id: str,
    suspended: bool,
    since: int | None,
    reason: str,
    by: str,
    trigger: str,
    count: int,
    decision_seq: int,
    history: list[dict[str, Any]] | None = None,
    acknowledged_tripwire_hashes: list[str] | tuple[str, ...] = (),
    expected_owner_uid: int | None = None,
) -> dict[str, Any]:
    """Create and Ed25519-sign a fail-closed employee suspension JSON object."""
    validate_safe_identifier(employee, "employee")
    validate_safe_identifier(employee_id, "employee_id")
    keys = load_owner_keys(owner_keys_path, expected_owner_uid=expected_owner_uid)
    rec = keys.get(key_id)
    if rec is None or rec.algorithm != "ed25519":
        raise SigningError("unknown_key", f"Unknown signing key for suspension: {key_id}")
    if rec.revoked_at is not None or rec.revoked_at_seq is not None:
        raise SigningError("revoked_key", f"Cannot sign suspension record with revoked key {key_id}")
    raw_priv = key_store.get_private_key(key_id)
    if not raw_priv:
        raise SigningError("key_unavailable", f"Missing private key for {key_id}")
    priv = ed25519.Ed25519PrivateKey.from_private_bytes(raw_priv)
    doc: dict[str, Any] = {
        "version": 1,
        "employee": employee,
        "employee_id": employee_id,
        "suspended": bool(suspended),
        "since": None if since is None else int(since),
        "reason": str(reason),
        "by": str(by),
        "trigger": str(trigger),
        "count": int(count),
        "decision_seq": int(decision_seq),
        "history": list((history or [])[-50:]),
        "acknowledged_tripwire_hashes": [str(h) for h in acknowledged_tripwire_hashes],
        "key_id": key_id,
        "signer_kind": rec.signer_kind,
    }
    doc["signature"] = b64u_encode(priv.sign(_suspension_signed_bytes(doc)))
    return doc


def _make_fail_closed_record(
    *,
    employee: str,
    employee_id: str,
    reason: str,
    trigger: str = "missing-or-invalid-suspension",
    count: int = 0,
    decision_seq: int = 0,
) -> SignedSuspensionRecord:
    return SignedSuspensionRecord(
        employee=employee,
        employee_id=employee_id,
        suspended=True,
        since=int(time.time()),
        reason=reason,
        by="trigger",
        trigger=trigger,
        count=count,
        decision_seq=decision_seq,
        key_id="",
        signer_kind="",
        signature="",
        fail_closed=True,
    )


def verify_suspension_doc(
    doc: dict[str, Any],
    *,
    owner_keys_path: Path,
    expected_employee_id: str | None = None,
    expected_employee: str | None = None,
    expected_owner_uid: int | None = None,
) -> SignedSuspensionRecord:
    """Verify an in-memory or on-disk signed suspension dictionary; invalid returns `fail_closed=True`."""
    try:
        if not isinstance(doc, dict) or doc.get("version") != 1:
            return _make_fail_closed_record(
                employee=expected_employee or "",
                employee_id=expected_employee_id or "",
                reason="Invalid suspension record version",
            )
        emp = validate_safe_identifier(doc["employee"], "employee")
        emp_id = validate_safe_identifier(doc["employee_id"], "employee_id")
        if expected_employee_id and emp_id != expected_employee_id:
            return _make_fail_closed_record(
                employee=expected_employee or "",
                employee_id=expected_employee_id,
                reason="Suspension record employee_id mismatch",
            )
        if expected_employee and emp != expected_employee:
            return _make_fail_closed_record(
                employee=expected_employee,
                employee_id=expected_employee_id or "",
                reason="Suspension record employee mismatch",
            )
        if type(doc.get("suspended")) is not bool:
            return _make_fail_closed_record(employee=emp, employee_id=emp_id, reason="Invalid suspension boolean")
        if type(doc.get("count")) is not int or int(doc["count"]) < 0:
            return _make_fail_closed_record(employee=emp, employee_id=emp_id, reason="Invalid suspension count")
        if type(doc.get("decision_seq")) is not int or int(doc["decision_seq"]) < 0:
            return _make_fail_closed_record(employee=emp, employee_id=emp_id, reason="Invalid suspension decision_seq")
        ack_hashes = doc.get("acknowledged_tripwire_hashes", [])
        if not isinstance(ack_hashes, list) or not all(isinstance(h, str) for h in ack_hashes):
            return _make_fail_closed_record(
                employee=emp, employee_id=emp_id, reason="Invalid acknowledged_tripwire_hashes field"
            )
        keys = load_owner_keys(owner_keys_path, expected_owner_uid=expected_owner_uid)
        kid = str(doc.get("key_id") or "")
        rec = keys.get(kid)
        if rec is None or rec.algorithm != "ed25519":
            return _make_fail_closed_record(
                employee=emp, employee_id=emp_id, reason="Unknown signing key on suspension record"
            )
        if rec.revoked_at is not None or rec.revoked_at_seq is not None:
            return _make_fail_closed_record(
                employee=emp, employee_id=emp_id, reason="Suspension signing key is revoked"
            )
        pub = ed25519.Ed25519PublicKey.from_public_bytes(b64u_decode(rec.public_key))
        pub.verify(b64u_decode(str(doc.get("signature") or "")), _suspension_signed_bytes(doc))
        return SignedSuspensionRecord(
            employee=emp,
            employee_id=emp_id,
            suspended=bool(doc["suspended"]),
            since=doc.get("since"),
            reason=str(doc.get("reason") or ""),
            by=str(doc.get("by") or ""),
            trigger=str(doc.get("trigger") or ""),
            count=int(doc["count"]),
            decision_seq=int(doc["decision_seq"]),
            key_id=kid,
            signer_kind=str(doc.get("signer_kind") or ""),
            signature=str(doc.get("signature") or ""),
            history=tuple(doc.get("history") or []),
            acknowledged_tripwire_hashes=tuple(ack_hashes),
            fail_closed=False,
        )
    except (KeyError, ValueError, TypeError, InvalidSignature, SigningError):
        return _make_fail_closed_record(
            employee=expected_employee or "",
            employee_id=expected_employee_id or "",
            reason="Suspension record signature verification failed",
        )


def read_verified_suspension(
    path: Path,
    *,
    owner_keys_path: Path,
    expected_employee_id: str | None = None,
    expected_employee: str | None = None,
    expected_owner_uid: int | None = None,
    max_mode: int = 0o640,
) -> SignedSuspensionRecord:
    """Read and verify one signed suspension file; ANY missing/damaged/unsigned state returns `fail_closed=True`."""
    try:
        doc = _read_json_nofollow(path, expected_owner_uid=expected_owner_uid, max_mode=max_mode)
    except (FileNotFoundError, OSError, ValueError, SigningError):
        return _make_fail_closed_record(
            employee=expected_employee or "",
            employee_id=expected_employee_id or "",
            reason="Suspension record missing or unreadable (failing closed)",
        )
    return verify_suspension_doc(
        doc,
        owner_keys_path=owner_keys_path,
        expected_employee_id=expected_employee_id,
        expected_employee=expected_employee,
        expected_owner_uid=expected_owner_uid,
    )


def reconcile_external_suspension(
    internal: SignedSuspensionRecord,
    external: SignedSuspensionRecord | None,
    *,
    external_has_offboard_cert: bool = False,
    decisions_highest_seq: int | None = None,
) -> SignedSuspensionRecord:
    """Reconcile internal APFS and mounted external suspension records (fail-closed A1 §2.2 / §4.2 / §13.2).

    - Missing/corrupt internal (`internal.fail_closed`) ALWAYS wins over any stale external mirror.
    - Signed offboard cert ALWAYS wins fail-closed.
    - A higher-`count` or higher-`decision_seq` external **suspension** (`external.suspended=True`) wins.
    - External `suspended=False` NEVER overrides a missing/fail-closed OR active `suspended=True` internal record.
    """
    if external_has_offboard_cert:
        return _make_fail_closed_record(
            employee=internal.employee or (external.employee if external else ""),
            employee_id=internal.employee_id or (external.employee_id if external else ""),
            reason="Completed offboard certificate present on external archive",
            trigger="offboarded",
            count=max(internal.count, external.count if external else 0) + 1,
            decision_seq=max(internal.decision_seq, external.decision_seq if external else 0),
        )
    if internal.fail_closed:
        return internal
    if external is None:
        return internal
    if external.fail_closed:
        return external
    if decisions_highest_seq is not None and external.decision_seq > int(decisions_highest_seq):
        return _make_fail_closed_record(
            employee=internal.employee,
            employee_id=internal.employee_id,
            reason="External suspension references future decision_seq beyond decisions.jsonl tip",
            trigger="corrupt-external-suspension",
            count=max(internal.count, external.count),
            decision_seq=internal.decision_seq,
        )
    if external.suspended and not internal.suspended:
        if external.count > internal.count or (
            external.count == internal.count and external.decision_seq >= internal.decision_seq
        ):
            return external
    if external.suspended and internal.suspended and external.count > internal.count:
        return external
    if internal.suspended and not external.suspended:
        # Stale/conflicting external 'not suspended' never clears an internal suspension
        return internal
    if external.count > internal.count and external.decision_seq >= internal.decision_seq:
        return external
    return internal


class EmployeeSuspensionStore:
    """Manage owner internal (`0600`), external mirror (`0600`), and employee-readable (`0640`) suspension records."""

    def __init__(
        self,
        *,
        owner_suspensions_dir: Path,
        owner_keys_path: Path,
        key_store: KeyStore,
        key_id: str,
        external_suspensions_dir: Path | None = None,
        expected_owner_uid: int | None = None,
    ) -> None:
        self.owner_suspensions_dir = Path(owner_suspensions_dir)
        self.owner_keys_path = Path(owner_keys_path)
        self.key_store = key_store
        self.key_id = key_id
        self.external_suspensions_dir = (
            Path(external_suspensions_dir) if external_suspensions_dir is not None else None
        )
        self.expected_owner_uid = expected_owner_uid

    def owner_path(self, employee_id: str) -> Path:
        safe_id = validate_safe_identifier(employee_id, "employee_id")
        return self.owner_suspensions_dir / f"{safe_id}.json"

    def external_path(self, employee_id: str) -> Path | None:
        if self.external_suspensions_dir is None:
            return None
        safe_id = validate_safe_identifier(employee_id, "employee_id")
        return self.external_suspensions_dir / f"{safe_id}.json"

    def read_authoritative(
        self,
        *,
        employee: str,
        employee_id: str,
        employee_suspension_path: Path,
        external_has_offboard_cert: bool = False,
        decisions_highest_seq: int | None = None,
        expected_owner_uid: int | None = None,
    ) -> SignedSuspensionRecord:
        """Read and verify internal, external mirror (when mounted), and employee copy fail-closed."""
        uid = self.expected_owner_uid if expected_owner_uid is None else expected_owner_uid
        internal = read_verified_suspension(
            self.owner_path(employee_id),
            owner_keys_path=self.owner_keys_path,
            expected_employee_id=employee_id,
            expected_employee=employee,
            expected_owner_uid=uid,
            max_mode=0o600,
        )
        ext_path = self.external_path(employee_id)
        external = None
        if ext_path is not None and self.external_suspensions_dir is not None and self.external_suspensions_dir.parent.exists():
            if ext_path.exists() or ext_path.is_symlink():
                external = read_verified_suspension(
                    ext_path,
                    owner_keys_path=self.owner_keys_path,
                    expected_employee_id=employee_id,
                    expected_employee=employee,
                    expected_owner_uid=uid,
                    max_mode=0o600,
                )
        chosen = reconcile_external_suspension(
            internal,
            external,
            external_has_offboard_cert=external_has_offboard_cert,
            decisions_highest_seq=decisions_highest_seq,
        )
        emp_copy = read_verified_suspension(
            employee_suspension_path,
            owner_keys_path=self.owner_keys_path,
            expected_employee_id=employee_id,
            expected_employee=employee,
            expected_owner_uid=uid,
            max_mode=0o640,
        )
        if emp_copy.fail_closed or (emp_copy.suspended and not chosen.suspended):
            return emp_copy
        return chosen

    def write_state(
        self,
        *,
        employee: str,
        employee_id: str,
        employee_suspension_path: Path,
        suspended: bool,
        reason: str,
        by: str,
        trigger: str,
        count: int,
        decision_seq: int,
        since: int | None = None,
        history: list[dict[str, Any]] | None = None,
        acknowledged_tripwire_hashes: list[str] | tuple[str, ...] | None = None,
        write_fn: Callable[[Path, bytes, int], None] | None = None,
    ) -> dict[str, Any]:
        """Sign and persist suspension state; on internal ENOSPC when suspending, mirror externally & invalidate internal files."""
        signed_since = since if since is not None else (int(time.time()) if suspended else None)
        merged_history = list(history) if history is not None else []
        prev: SignedSuspensionRecord | None = None
        if history is None or acknowledged_tripwire_hashes is None:
            owner_p = self.owner_path(employee_id)
            if owner_p.exists():
                prev = read_verified_suspension(
                    owner_p,
                    owner_keys_path=self.owner_keys_path,
                    expected_employee_id=employee_id,
                    expected_employee=employee,
                    expected_owner_uid=self.expected_owner_uid,
                    max_mode=0o600,
                )
        if history is None:
            if prev is not None and not prev.fail_closed:
                merged_history = list(prev.history)
            if suspended:
                merged_history.append(
                    {
                        "count": int(count),
                        "suspended": True,
                        "since": signed_since,
                        "trigger": str(trigger),
                    }
                )
        prev_acks = list(prev.acknowledged_tripwire_hashes) if prev is not None and not prev.fail_closed else []
        if acknowledged_tripwire_hashes is None:
            merged_acks = prev_acks
        else:
            merged_acks = list(dict.fromkeys([*prev_acks, *(str(h) for h in acknowledged_tripwire_hashes)]))
        doc = sign_suspension_dict(
            key_store=self.key_store,
            owner_keys_path=self.owner_keys_path,
            key_id=self.key_id,
            employee=employee,
            employee_id=employee_id,
            suspended=suspended,
            since=signed_since,
            reason=reason,
            by=by,
            trigger=trigger,
            count=count,
            decision_seq=decision_seq,
            history=merged_history,
            acknowledged_tripwire_hashes=merged_acks,
            expected_owner_uid=self.expected_owner_uid,
        )
        owner_p = self.owner_path(employee_id)
        ext_p = self.external_path(employee_id)

        if ext_p is not None and self.external_suspensions_dir is not None and self.external_suspensions_dir.parent.exists():
            try:
                _atomic_write_json_mode(ext_p, doc, 0o600, write_fn=write_fn)
            except OSError:
                if not suspended:
                    raise

        try:
            _atomic_write_json_mode(owner_p, doc, 0o600, write_fn=write_fn)
            _atomic_write_json_mode(employee_suspension_path, doc, 0o640, write_fn=write_fn)
        except OSError as exc:
            if suspended and exc.errno == errno.ENOSPC:
                owner_invalidate_suspensions_on_enospc([owner_p, employee_suspension_path])
                return doc
            raise
        return doc
