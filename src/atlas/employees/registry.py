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

from .signing import (
    KeyStore,
    SigningError,
    b64u_decode,
    b64u_encode,
    canonical_json_bytes,
    load_owner_keys,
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
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
            fh.flush()
            full_fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _read_json_nofollow(path: Path) -> dict[str, Any]:
    fd = os.open(path, os.O_RDONLY | _O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size <= 0:
            raise ValueError("empty or non-regular file")
        with os.fdopen(fd, "r", encoding="utf-8", errors="strict") as fh:
            data = json.loads(fh.read())
        if not isinstance(data, dict):
            raise ValueError("expected JSON object")
        return data
    except OSError:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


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
        doc = _read_json_nofollow(self.path)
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
        return _read_json_nofollow(self.volume_pin_path)


def canonical_args_sha256(args: Any) -> str:
    """Deterministic SHA-256 hex digest of sorted-keys canonical UTF-8 JSON tool arguments (A2 §4.2)."""
    raw = json.dumps(args, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode("utf-8")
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
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(line)
                fh.flush()
                os.fsync(fh.fileno())
        except OSError:
            raise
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
) -> dict[str, Any]:
    """Create and Ed25519-sign a fail-closed employee suspension JSON object."""
    keys = load_owner_keys(owner_keys_path)
    rec = keys.get(key_id)
    if rec is None or rec.algorithm != "ed25519":
        raise SigningError("unknown_key", f"Unknown signing key for suspension: {key_id}")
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
        "key_id": key_id,
        "signer_kind": rec.signer_kind,
    }
    doc["signature"] = b64u_encode(priv.sign(_suspension_signed_bytes(doc)))
    return doc


def read_verified_suspension(
    path: Path,
    *,
    owner_keys_path: Path,
    expected_employee_id: str | None = None,
    expected_employee: str | None = None,
) -> SignedSuspensionRecord:
    """Read and verify one signed suspension file; ANY missing/damaged/unsigned state returns `suspended=True`."""

    def _fail_closed(reason: str) -> SignedSuspensionRecord:
        return SignedSuspensionRecord(
            employee=expected_employee or "",
            employee_id=expected_employee_id or "",
            suspended=True,
            since=int(time.time()),
            reason=reason,
            by="trigger",
            trigger="missing-or-invalid-suspension",
            count=0,
            decision_seq=0,
            key_id="",
            signer_kind="",
            signature="",
        )

    try:
        doc = _read_json_nofollow(path)
    except (FileNotFoundError, OSError, ValueError):
        return _fail_closed("Suspension record missing or unreadable (failing closed)")

    try:
        if doc.get("version") != 1:
            return _fail_closed("Invalid suspension record version")
        emp = str(doc["employee"])
        emp_id = str(doc["employee_id"])
        if expected_employee_id and emp_id != expected_employee_id:
            return _fail_closed("Suspension record employee_id mismatch")
        if expected_employee and emp != expected_employee:
            return _fail_closed("Suspension record employee mismatch")
        if type(doc.get("suspended")) is not bool:
            return _fail_closed("Invalid suspension boolean")
        if type(doc.get("count")) is not int or int(doc["count"]) < 0:
            return _fail_closed("Invalid suspension count")
        if type(doc.get("decision_seq")) is not int or int(doc["decision_seq"]) < 0:
            return _fail_closed("Invalid suspension decision_seq")
        keys = load_owner_keys(owner_keys_path)
        kid = str(doc.get("key_id") or "")
        rec = keys.get(kid)
        if rec is None or rec.algorithm != "ed25519":
            return _fail_closed("Unknown signing key on suspension record")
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
        )
    except (KeyError, ValueError, TypeError, InvalidSignature, SigningError):
        return _fail_closed("Suspension record signature verification failed")


def reconcile_external_suspension(
    internal: SignedSuspensionRecord,
    external: SignedSuspensionRecord | None,
    *,
    external_has_offboard_cert: bool = False,
) -> SignedSuspensionRecord:
    """Reconcile internal APFS and mounted external suspension records (A1 §2.2 / §4.2)."""
    if external_has_offboard_cert:
        return SignedSuspensionRecord(
            employee=internal.employee or (external.employee if external else ""),
            employee_id=internal.employee_id or (external.employee_id if external else ""),
            suspended=True,
            since=int(time.time()),
            reason="Completed offboard certificate present on external archive",
            by="trigger",
            trigger="offboarded",
            count=max(internal.count, external.count if external else 0) + 1,
            decision_seq=max(internal.decision_seq, external.decision_seq if external else 0),
            key_id=internal.key_id,
            signer_kind=internal.signer_kind,
            signature="",
        )
    if external is None or external.trigger == "missing-or-invalid-suspension":
        return internal
    if external.count > internal.count:
        return external
    if external.count == internal.count:
        if external.decision_seq > internal.decision_seq:
            return external
        if external.suspended and not internal.suspended:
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
    ) -> None:
        self.owner_suspensions_dir = Path(owner_suspensions_dir)
        self.owner_keys_path = Path(owner_keys_path)
        self.key_store = key_store
        self.key_id = key_id
        self.external_suspensions_dir = (
            Path(external_suspensions_dir) if external_suspensions_dir is not None else None
        )

    def owner_path(self, employee_id: str) -> Path:
        return self.owner_suspensions_dir / f"{employee_id}.json"

    def external_path(self, employee_id: str) -> Path | None:
        if self.external_suspensions_dir is None:
            return None
        return self.external_suspensions_dir / f"{employee_id}.json"

    def read_authoritative(
        self,
        *,
        employee: str,
        employee_id: str,
        employee_suspension_path: Path,
        external_has_offboard_cert: bool = False,
    ) -> SignedSuspensionRecord:
        """Read and verify internal, external mirror (when mounted), and employee copy fail-closed."""
        internal = read_verified_suspension(
            self.owner_path(employee_id),
            owner_keys_path=self.owner_keys_path,
            expected_employee_id=employee_id,
            expected_employee=employee,
        )
        ext_path = self.external_path(employee_id)
        external = None
        if ext_path is not None and self.external_suspensions_dir is not None and self.external_suspensions_dir.parent.exists():
            if ext_path.exists():
                external = read_verified_suspension(
                    ext_path,
                    owner_keys_path=self.owner_keys_path,
                    expected_employee_id=employee_id,
                    expected_employee=employee,
                )
        chosen = reconcile_external_suspension(
            internal, external, external_has_offboard_cert=external_has_offboard_cert
        )
        emp_copy = read_verified_suspension(
            employee_suspension_path,
            owner_keys_path=self.owner_keys_path,
            expected_employee_id=employee_id,
            expected_employee=employee,
        )
        if emp_copy.suspended and not chosen.suspended and emp_copy.trigger == "missing-or-invalid-suspension":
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
        write_fn: Callable[[Path, bytes, int], None] | None = None,
    ) -> dict[str, Any]:
        """Sign and persist suspension state; on internal ENOSPC when suspending, mirror externally & invalidate internal files."""
        doc = sign_suspension_dict(
            key_store=self.key_store,
            owner_keys_path=self.owner_keys_path,
            key_id=self.key_id,
            employee=employee,
            employee_id=employee_id,
            suspended=suspended,
            since=since if since is not None else (int(time.time()) if suspended else None),
            reason=reason,
            by=by,
            trigger=trigger,
            count=count,
            decision_seq=decision_seq,
            history=history,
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
                # §2.3 full-disk invalidation fallback: never leave a stale 'not suspended' file behind!
                owner_invalidate_suspensions_on_enospc([owner_p, employee_suspension_path])
                return doc
            raise
        return doc
