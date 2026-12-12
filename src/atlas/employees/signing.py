"""Ed25519 (and WebAuthn ES256) owner decision signing, chain verification, and SigningHook (A1 §3)."""
from __future__ import annotations

import base64
import dataclasses
import errno
import hashlib
import json
import os
import re
import stat
import sys
import tempfile
import time
import uuid
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Callable, Protocol, runtime_checkable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from .._filelock import exclusive_lock
from .contracts import OffboardHookResult, SigningHook, SigningVerifier, VerificationResult

_SAFE_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)

DOMAIN_PREFIX = b"atlas-decision-v1\n"
SIGNING_KEYRING_SERVICE = "atlas-signing"
GENESIS_PREV_HASH = "0" * 64
MAX_CLOCK_SKEW_SECONDS = 60
HIRE_MAX_SECONDS = 366 * 86400
WIDENING_MAX_SECONDS = 30 * 86400
RESUME_MAX_SECONDS = 3600
FIRST_WIDENING_MIN_TASKS = 20

DECISION_KINDS = ("hire", "widening", "resume", "offboard", "role_pack", "template_change")
# Owner-signed artifacts that are not decision-chain envelopes (E6 contract). A key may be
# authorised for them in `owner-keys.json`, but they are never valid `kind`s of a decision.
ARTIFACT_KINDS = ("eval_receipt",)
KEY_ALLOWED_KINDS = DECISION_KINDS + ARTIFACT_KINDS
AUTONOMY_LEVELS = ("probation", "earned", "trusted")
ENVELOPE_FIELDS = frozenset(
    {
        "version",
        "kind",
        "employee",
        "employee_id",
        "seq",
        "prev_hash",
        "issued_at",
        "valid_until",
        "payload",
        "key_id",
        "signer_kind",
        "signature",
    }
)
UNSIGNED_FIELDS = ENVELOPE_FIELDS - {"signature"}
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


class SigningError(RuntimeError):
    """Structured fail-closed error raised during signing or verification."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


class ClockSkewError(SigningError):
    """Distinct clock-skew error when envelope timestamps exceed owner verification clock."""

    def __init__(self, message: str) -> None:
        super().__init__("clock_skew", message)


def b64u_encode(raw: bytes) -> str:
    """Base64url encode without padding."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    """Strict unpadded/padded base64url decode."""
    if not isinstance(text, str) or not text:
        raise ValueError("empty base64url field")
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode((text + pad).encode("ascii"))


def _strict_int(value: Any, name: str, *, minimum: int | None = None) -> int:
    if type(value) is not int:
        raise SigningError("invalid_schema", f"{name} must be an integer, got {type(value).__name__}")
    if minimum is not None and value < minimum:
        raise SigningError("invalid_schema", f"{name} must be >= {minimum}, got {value}")
    return value


def _strict_nonempty_str(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise SigningError("invalid_schema", f"{name} must be a non-empty string")
    return value


def _strict_decimal_str(value: Any, name: str, *, positive: bool = False) -> Decimal:
    if not isinstance(value, str) or not value.strip():
        raise SigningError("invalid_schema", f"{name} must be a decimal string")
    try:
        dec = Decimal(value)
    except (InvalidOperation, ValueError) as exc:
        raise SigningError("invalid_schema", f"{name} is not a valid decimal string: {value!r}") from exc
    if not dec.is_finite():
        raise SigningError("invalid_schema", f"{name} must be finite")
    if positive and dec <= Decimal("0"):
        raise SigningError("invalid_schema", f"{name} must be > 0")
    if not positive and dec < Decimal("0"):
        raise SigningError("invalid_schema", f"{name} must be >= 0")
    return dec


def _assert_no_floats(value: Any, path: str = "envelope") -> None:
    """Enforce deterministic JSON values across signed envelopes (never floats)."""
    if type(value) in (type(None), bool, int, str):
        return
    if isinstance(value, float):
        raise SigningError("invalid_schema", f"Floats are forbidden in signed envelopes ({path})")
    if isinstance(value, list):
        for idx, item in enumerate(value):
            _assert_no_floats(item, f"{path}[{idx}]")
        return
    if isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str):
                raise SigningError("invalid_schema", f"Non-string JSON key in {path}")
            _assert_no_floats(v, f"{path}.{k}")
        return
    raise SigningError("invalid_schema", f"Unsupported value type {type(value).__name__} in {path}")


def canonical_json_bytes(body_or_envelope: dict[str, Any], *, strip_signature: bool = True) -> bytes:
    """Serialize signed body or full envelope line deterministically in compact sorted-keys UTF-8."""
    if not isinstance(body_or_envelope, dict):
        raise SigningError("invalid_schema", "Envelope must be a JSON object")
    if strip_signature:
        body = {k: v for k, v in body_or_envelope.items() if k != "signature"}
    else:
        body = dict(body_or_envelope)
    _assert_no_floats(body)
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def canonical_signed_bytes(envelope: dict[str, Any]) -> bytes:
    """Return exact domain-separated bytes signed under A1 §3.1."""
    body = {k: v for k, v in envelope.items() if k != "signature"}
    return DOMAIN_PREFIX + canonical_json_bytes(body, strip_signature=False)


def envelope_line_sha256(envelope: dict[str, Any]) -> str:
    """Compute SHA-256 hex digest of an envelope's canonical JSON line for `prev_hash` chaining."""
    return hashlib.sha256(canonical_json_bytes(envelope, strip_signature=False)).hexdigest()


def assert_owner_owned_fd(
    fd: int,
    *,
    expected_owner_uid: int | None = None,
    max_mode: int = 0o640,
    path_hint: Path | None = None,
) -> None:
    """Verify via `fstat` that descriptor is a regular owner-owned file with no disallowed permissions."""
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        raise SigningError("invalid_file_type", f"Expected regular file: {path_hint or '<fd>'}")
    if expected_owner_uid is not None and st.st_uid != int(expected_owner_uid):
        raise SigningError(
            "invalid_owner",
            f"Owner check failed for {path_hint or '<fd>'}: UID {st.st_uid} != expected {expected_owner_uid}",
        )
    actual_mode = stat.S_IMODE(st.st_mode)
    if (actual_mode & ~max_mode) != 0:
        raise SigningError(
            "bad_permissions",
            f"Permissive mode {oct(actual_mode)} > allowed {oct(max_mode)} on {path_hint or '<fd>'}",
        )


def _read_text_nofollow(
    path: Path,
    *,
    expected_owner_uid: int | None = None,
    max_mode: int = 0o644,
) -> str:
    flags = os.O_RDONLY | _O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise SigningError("unreadable_file", f"Cannot safely read {path}: {exc}") from exc
    wrapped = False
    try:
        assert_owner_owned_fd(fd, expected_owner_uid=expected_owner_uid, max_mode=max_mode, path_hint=path)
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            wrapped = True
            return fh.read()
    except OSError as exc:
        raise SigningError("unreadable_file", f"Cannot safely read {path}: {exc}") from exc
    finally:
        if not wrapped:
            try:
                os.close(fd)
            except OSError:
                pass


def validate_safe_identifier(value: Any, field_name: str) -> str:
    """Validate slug / employee_id contains zero path traversal or separator tokens."""
    if not isinstance(value, str) or not _SAFE_IDENTIFIER_RE.fullmatch(value) or ".." in value:
        raise SigningError("invalid_schema", f"Invalid safe identifier for {field_name}: {value!r}")
    return value


_EXACT_PASS_TOKENS = frozenset({"pass", "passed", "ok", "true", "verified", "clean", "done", "yes"})
_NEGATED_PREFIX_WORDS = frozenset({"no", "not", "fail", "failed", "failure", "error", "skip", "skipped", "false"})


def _checks_passed_valid(checks_passed: Any) -> bool:
    if checks_passed is True:
        return True
    if isinstance(checks_passed, list) and len(checks_passed) > 0:
        for item in checks_passed:
            if item is True:
                continue
            if isinstance(item, str) and item.strip():
                low = item.strip().lower()
                if low in _EXACT_PASS_TOKENS:
                    continue
                sep_idx = max(low.rfind(":"), low.rfind("="))
                if sep_idx > 0:
                    prefix = low[:sep_idx].strip()
                    suffix = low[sep_idx + 1 :].strip()
                    p_words = set(re.split(r"[^a-z0-9]+", prefix))
                    if suffix in _EXACT_PASS_TOKENS and not (p_words & _NEGATED_PREFIX_WORDS):
                        continue
                return False
            if isinstance(item, dict) and (item.get("ok") is True or item.get("passed") is True):
                continue
            return False
        return True
    return False


def _full_fsync_fd(fd: int) -> None:
    if sys.platform == "darwin":
        import fcntl

        if hasattr(fcntl, "F_FULLFSYNC"):
            try:
                fcntl.fcntl(fd, fcntl.F_FULLFSYNC)
                return
            except OSError as exc:
                if exc.errno not in (errno.ENOTSUP, errno.EINVAL):
                    raise
    os.fsync(fd)


def fsync_parent_dir(path: Path) -> None:
    """Durable directory sync (`F_FULLFSYNC` on macOS) after atomic `os.replace` rename."""
    dfd = os.open(path.parent, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW)
    try:
        _full_fsync_fd(dfd)
    finally:
        os.close(dfd)


def _atomic_write_text(path: Path, text: str, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    wrapped = False
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            wrapped = True
            fh.write(text)
            fh.flush()
            _full_fsync_fd(fh.fileno())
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


@runtime_checkable
class KeyStore(Protocol):
    """Owner-only private signing key backend (Keychain in production, memory in tests)."""

    def get_private_key(self, key_id: str) -> bytes | None: ...

    def set_private_key(self, key_id: str, raw_private_bytes: bytes) -> None: ...


class KeychainKeyStore:
    """Store 32-byte Ed25519 private keys solely inside the owner macOS Keychain (`atlas-signing`)."""

    def __init__(self, service: str = SIGNING_KEYRING_SERVICE) -> None:
        self.service = service

    def _keyring(self):
        import keyring

        return keyring

    def get_private_key(self, key_id: str) -> bytes | None:
        raw = self._keyring().get_password(self.service, key_id)
        if not raw:
            return None
        return b64u_decode(raw)

    def set_private_key(self, key_id: str, raw_private_bytes: bytes) -> None:
        if len(raw_private_bytes) != 32:
            raise ValueError("Ed25519 private key seed must be 32 bytes")
        self._keyring().set_password(self.service, key_id, b64u_encode(raw_private_bytes))


class InMemoryKeyStore:
    """Isolated in-memory KeyStore implementation for unit/integration tests."""

    def __init__(self) -> None:
        self._keys: dict[str, bytes] = {}

    def get_private_key(self, key_id: str) -> bytes | None:
        return self._keys.get(key_id)

    def set_private_key(self, key_id: str, raw_private_bytes: bytes) -> None:
        self._keys[key_id] = bytes(raw_private_bytes)


@dataclass(frozen=True)
class OwnerKeyRecord:
    """One trusted owner or passkey public key entry stored in `owner-keys.json`."""

    key_id: str
    algorithm: str  # "ed25519" | "es256-webauthn"
    public_key: str  # base64url raw 32B Ed25519 pubkey or SPKI/raw P-256 pubkey
    signer_kind: str  # "owner_keychain" | "phone_passkey"
    allowed_kinds: tuple[str, ...]
    revoked_at: int | None = None
    revoked_at_seq: int | None = None
    rp_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "key_id": self.key_id,
            "algorithm": self.algorithm,
            "public_key": self.public_key,
            "signer_kind": self.signer_kind,
            "allowed_kinds": list(self.allowed_kinds),
            "revoked_at": self.revoked_at,
        }
        if self.revoked_at_seq is not None:
            out["revoked_at_seq"] = self.revoked_at_seq
        if self.rp_id is not None:
            out["rp_id"] = self.rp_id
        return out


def ed25519_key_id(raw_public_bytes: bytes) -> str:
    """Derive canonical A1 §3.1 key_id from 32-byte raw Ed25519 public key."""
    return f"owner-ed25519-{hashlib.sha256(raw_public_bytes).hexdigest()[:16]}"


def generate_owner_ed25519_key(
    key_store: KeyStore,
    owner_keys_path: Path,
    *,
    allowed_kinds: tuple[str, ...] = KEY_ALLOWED_KINDS,
) -> OwnerKeyRecord:
    """Generate a new owner Ed25519 keypair, storing private seed in `key_store` and public key on disk."""
    priv = ed25519.Ed25519PrivateKey.generate()
    raw_priv = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    raw_pub = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    kid = ed25519_key_id(raw_pub)
    key_store.set_private_key(kid, raw_priv)
    rec = OwnerKeyRecord(
        key_id=kid,
        algorithm="ed25519",
        public_key=b64u_encode(raw_pub),
        signer_kind="owner_keychain",
        allowed_kinds=tuple(allowed_kinds),
    )
    existing = load_owner_keys(owner_keys_path) if owner_keys_path.exists() else {}
    existing[kid] = rec
    save_owner_keys(owner_keys_path, existing)
    return rec


def save_owner_keys(owner_keys_path: Path, keys: dict[str, OwnerKeyRecord]) -> None:
    """Atomically save `owner-keys.json` with mode `0644` (public keys only)."""
    doc = {"version": 1, "keys": [k.to_dict() for k in keys.values()]}
    _atomic_write_text(owner_keys_path, json.dumps(doc, indent=2, sort_keys=True) + "\n", 0o644)


def load_owner_keys(
    owner_keys_path: Path,
    *,
    expected_owner_uid: int | None = None,
) -> dict[str, OwnerKeyRecord]:
    """Load `owner-keys.json` strictly with `O_NOFOLLOW`, rejecting malformed schemas."""
    try:
        raw = _read_text_nofollow(owner_keys_path, expected_owner_uid=expected_owner_uid, max_mode=0o644)
    except FileNotFoundError as exc:
        raise SigningError("missing_owner_keys", f"Missing owner-keys.json at {owner_keys_path}") from exc
    try:
        doc = json.loads(raw)
    except ValueError as exc:
        raise SigningError("corrupt_owner_keys", f"Malformed owner-keys.json: {exc}") from exc
    if not isinstance(doc, dict) or doc.get("version") != 1 or not isinstance(doc.get("keys"), list):
        raise SigningError("corrupt_owner_keys", "Invalid owner-keys.json structure")
    out: dict[str, OwnerKeyRecord] = {}
    for entry in doc["keys"]:
        if not isinstance(entry, dict):
            raise SigningError("corrupt_owner_keys", "owner-keys.json entry is not an object")
        kid = _strict_nonempty_str(entry.get("key_id"), "key_id")
        alg = _strict_nonempty_str(entry.get("algorithm"), "algorithm")
        pub = _strict_nonempty_str(entry.get("public_key"), "public_key")
        skind = _strict_nonempty_str(entry.get("signer_kind"), "signer_kind")
        allowed = entry.get("allowed_kinds")
        if not isinstance(allowed, list) or not all(isinstance(k, str) and k in KEY_ALLOWED_KINDS for k in allowed):
            raise SigningError("corrupt_owner_keys", f"Invalid allowed_kinds for key {kid}")
        rev = entry.get("revoked_at")
        if rev is not None:
            _strict_int(rev, "revoked_at", minimum=0)
        rev_seq = entry.get("revoked_at_seq")
        if rev_seq is not None:
            _strict_int(rev_seq, "revoked_at_seq", minimum=0)
        rp_id = entry.get("rp_id")
        if rp_id is not None and not isinstance(rp_id, str):
            raise SigningError("corrupt_owner_keys", f"Invalid rp_id for key {kid}")
        out[kid] = OwnerKeyRecord(
            key_id=kid,
            algorithm=alg,
            public_key=pub,
            signer_kind=skind,
            allowed_kinds=tuple(allowed),
            revoked_at=rev,
            revoked_at_seq=rev_seq,
            rp_id=rp_id,
        )
    return out


def validate_envelope_schema(envelope: dict[str, Any]) -> None:
    """Validate strict envelope schema, fields, per-kind `valid_until`, and required payloads."""
    if not isinstance(envelope, dict):
        raise SigningError("invalid_schema", "Envelope must be a JSON object")
    keys = set(envelope.keys())
    unknown = keys - ENVELOPE_FIELDS
    if unknown:
        raise SigningError("unknown_field", f"Unknown top-level field(s): {sorted(unknown)}")
    missing = ENVELOPE_FIELDS - keys
    if missing:
        raise SigningError("invalid_schema", f"Missing envelope field(s): {sorted(missing)}")
    _assert_no_floats(envelope)

    version = _strict_int(envelope["version"], "version")
    if version != 1:
        raise SigningError("unsupported_version", f"Unsupported envelope version: {version}")
    kind = _strict_nonempty_str(envelope["kind"], "kind")
    if kind not in DECISION_KINDS:
        raise SigningError("invalid_kind", f"Unknown decision kind: {kind!r}")

    emp = envelope["employee"]
    emp_id = envelope["employee_id"]
    if kind in ("role_pack", "template_change"):
        if emp is not None or emp_id is not None:
            raise SigningError("invalid_schema", f"{kind} shared chain requires employee=None and employee_id=None")
    else:
        validate_safe_identifier(emp, "employee")
        validate_safe_identifier(emp_id, "employee_id")

    _strict_int(envelope["seq"], "seq", minimum=1)
    prev_hash = _strict_nonempty_str(envelope["prev_hash"], "prev_hash")
    if len(prev_hash) != 64 or any(c not in "0123456789abcdef" for c in prev_hash):
        raise SigningError("invalid_schema", "prev_hash must be 64 lowercase hex chars")
    issued_at = _strict_int(envelope["issued_at"], "issued_at", minimum=0)
    valid_until = envelope["valid_until"]
    if valid_until is not None:
        _strict_int(valid_until, "valid_until", minimum=0)

    _strict_nonempty_str(envelope["key_id"], "key_id")
    skind = _strict_nonempty_str(envelope["signer_kind"], "signer_kind")
    if skind not in ("owner_keychain", "phone_passkey"):
        raise SigningError("invalid_signer_kind", f"Invalid signer_kind: {skind!r}")
    _strict_nonempty_str(envelope["signature"], "signature")

    payload = envelope["payload"]
    if not isinstance(payload, dict):
        raise SigningError("invalid_schema", "payload must be an object")

    if kind == "hire":
        if valid_until is None or valid_until <= issued_at or valid_until > issued_at + HIRE_MAX_SECONDS:
            raise SigningError(
                "invalid_valid_until",
                "hire requires issued_at < valid_until <= issued_at + 366 days",
            )
        _strict_nonempty_str(payload.get("role"), "payload.role")
        _strict_nonempty_str(payload.get("client"), "payload.client")
        _strict_nonempty_str(payload.get("owner"), "payload.owner")
        listed = payload.get("listed_people")
        if not isinstance(listed, list) or not all(type(x) is int and x > 0 for x in listed):
            raise SigningError("invalid_schema", "payload.listed_people must be a list of positive integer IDs")
        targets = payload.get("targets")
        if not isinstance(targets, list) or not all(isinstance(t, str) and t.strip() for t in targets):
            raise SigningError("invalid_schema", "payload.targets must be a list of non-empty strings")
        _strict_nonempty_str(payload.get("model"), "payload.model")
        prices = payload.get("model_price_usd")
        if not isinstance(prices, dict):
            raise SigningError("invalid_schema", "payload.model_price_usd must be an object")
        for pf in ("input", "cached_input", "output", "cache_write"):
            if pf not in prices:
                raise SigningError("invalid_schema", f"payload.model_price_usd missing {pf}")
            _strict_decimal_str(prices[pf], f"payload.model_price_usd.{pf}", positive=False)
        _strict_decimal_str(payload.get("monthly_budget_usd"), "payload.monthly_budget_usd", positive=True)
        allowlist = payload.get("tool_allowlist")
        if not isinstance(allowlist, list) or not all(isinstance(t, str) and t.strip() for t in allowlist):
            raise SigningError("invalid_schema", "payload.tool_allowlist must be a list of strings")
        _strict_nonempty_str(payload.get("config_sha256"), "payload.config_sha256")
        _strict_nonempty_str(payload.get("role_pack_sha256"), "payload.role_pack_sha256")
        _strict_nonempty_str(payload.get("probation_stage"), "payload.probation_stage")

    elif kind == "widening":
        if valid_until is None or valid_until <= issued_at or valid_until > issued_at + WIDENING_MAX_SECONDS:
            raise SigningError(
                "invalid_valid_until",
                "widening requires issued_at < valid_until <= issued_at + 30 days",
            )
        level = _strict_nonempty_str(payload.get("autonomy_level"), "payload.autonomy_level")
        if level not in AUTONOMY_LEVELS:
            raise SigningError("invalid_schema", f"Invalid autonomy_level: {level!r}")
        _strict_int(payload.get("tasks_completed"), "payload.tasks_completed", minimum=0)
        _strict_int(payload.get("suspensions_since_hire"), "payload.suspensions_since_hire", minimum=0)
        _strict_nonempty_str(payload.get("reason"), "payload.reason")
        if payload.get("budget_usd") is not None:
            _strict_decimal_str(payload["budget_usd"], "payload.budget_usd", positive=True)

    elif kind == "resume":
        if valid_until is None or valid_until <= issued_at or valid_until > issued_at + RESUME_MAX_SECONDS:
            raise SigningError(
                "invalid_valid_until",
                "resume requires issued_at < valid_until <= issued_at + 3600 seconds",
            )
        _strict_nonempty_str(payload.get("reason"), "payload.reason")
        _strict_int(payload.get("resumes_suspension_count"), "payload.resumes_suspension_count", minimum=1)
        _strict_int(payload.get("resumes_since"), "payload.resumes_since", minimum=0)
        if not isinstance(payload.get("after_trigger"), str):
            raise SigningError("invalid_schema", "payload.after_trigger must be a string")

    elif kind == "offboard":
        if valid_until is not None:
            raise SigningError("invalid_valid_until", "offboard requires valid_until = null")
        _strict_nonempty_str(payload.get("install_or_employee_id"), "payload.install_or_employee_id")
        _strict_nonempty_str(payload.get("reason"), "payload.reason")
        _strict_nonempty_str(payload.get("plan_sha256"), "payload.plan_sha256")
        _strict_nonempty_str(payload.get("archive_sha256"), "payload.archive_sha256")
        audits = payload.get("audit_sha256s")
        if not isinstance(audits, list) or not all(isinstance(a, str) for a in audits):
            raise SigningError("invalid_schema", "payload.audit_sha256s must be a list of strings")
        if not _checks_passed_valid(payload.get("checks_passed")):
            raise SigningError("invalid_schema", "payload.checks_passed must be True or non-empty passing checks")

    elif kind == "role_pack":
        if valid_until is not None and valid_until <= issued_at:
            raise SigningError("invalid_valid_until", "role_pack requires valid_until > issued_at when set")
        _strict_nonempty_str(payload.get("pack_id"), "payload.pack_id")
        _strict_nonempty_str(payload.get("pack_version"), "payload.pack_version")
        _strict_nonempty_str(payload.get("manifest_sha256"), "payload.manifest_sha256")
        files = payload.get("files")
        if not isinstance(files, dict) or not all(
            isinstance(k, str) and isinstance(v, str) and len(v) == 64 for k, v in files.items()
        ):
            raise SigningError("invalid_schema", "payload.files must map relative paths to hex SHA-256 digests")

    elif kind == "template_change":
        if valid_until is not None:
            raise SigningError("invalid_valid_until", "template_change requires valid_until = null")
        _strict_nonempty_str(payload.get("template_id"), "payload.template_id")
        _strict_nonempty_str(payload.get("template_version"), "payload.template_version")
        _strict_nonempty_str(payload.get("template_sha256"), "payload.template_sha256")
        _strict_nonempty_str(payload.get("previous_sha256"), "payload.previous_sha256")
        _strict_nonempty_str(payload.get("summary"), "payload.summary")


def _verify_signature_for_key(key: OwnerKeyRecord, signed_bytes: bytes, signature_str: str) -> None:
    if key.algorithm == "ed25519":
        if key.signer_kind != "owner_keychain":
            raise SigningError("invalid_signature", "Ed25519 key must have signer_kind owner_keychain")
        try:
            pub_raw = b64u_decode(key.public_key)
            sig_raw = b64u_decode(signature_str)
            pub = ed25519.Ed25519PublicKey.from_public_bytes(pub_raw)
            pub.verify(sig_raw, signed_bytes)
        except (ValueError, InvalidSignature) as exc:
            raise SigningError("invalid_signature", f"Ed25519 signature verification failed: {exc}") from exc
        return

    if key.algorithm == "es256-webauthn":
        if key.signer_kind != "phone_passkey" or not key.rp_id:
            raise SigningError("invalid_signature", "ES256 WebAuthn key requires signer_kind phone_passkey and rp_id")
        try:
            bundle = json.loads(b64u_decode(signature_str).decode("utf-8"))
            if not isinstance(bundle, dict):
                raise ValueError("signature bundle is not an object")
            auth_data = b64u_decode(str(bundle["authenticatorData"]))
            client_raw = b64u_decode(str(bundle["clientDataJSON"]))
            der_sig = b64u_decode(str(bundle["signature"]))
            client_json = json.loads(client_raw.decode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            raise SigningError("invalid_signature", f"Malformed WebAuthn signature bundle: {exc}") from exc

        expected_challenge = b64u_encode(hashlib.sha256(signed_bytes).digest())
        expected_origin = f"https://{key.rp_id}"
        if (
            not isinstance(client_json, dict)
            or client_json.get("type") != "webauthn.get"
            or client_json.get("challenge") != expected_challenge
            or client_json.get("origin") != expected_origin
            or bool(client_json.get("crossOrigin"))
        ):
            raise SigningError("invalid_signature", "WebAuthn clientDataJSON check failed")

        if len(auth_data) < 37:
            raise SigningError("invalid_signature", "WebAuthn authenticatorData too short")
        expected_rp_hash = hashlib.sha256(key.rp_id.encode("utf-8")).digest()
        if auth_data[:32] != expected_rp_hash:
            raise SigningError("invalid_signature", "WebAuthn rpIdHash mismatch")
        flags = auth_data[32]
        if (flags & 0x01) == 0 or (flags & 0x04) == 0:
            raise SigningError("invalid_signature", "WebAuthn user-present (UP) or user-verified (UV) flag missing")

        try:
            pub_raw = b64u_decode(key.public_key)
            if len(pub_raw) == 65 and pub_raw[0] == 0x04:
                ec_pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pub_raw)
            else:
                loaded = serialization.load_der_public_key(pub_raw)
                if not isinstance(loaded, ec.EllipticCurvePublicKey):
                    raise ValueError("Not an EC public key")
                ec_pub = loaded
            msg = auth_data + hashlib.sha256(client_raw).digest()
            ec_pub.verify(der_sig, msg, ec.ECDSA(hashes.SHA256()))
        except (ValueError, InvalidSignature) as exc:
            raise SigningError("invalid_signature", f"WebAuthn ES256 signature invalid: {exc}") from exc
        return

    raise SigningError("invalid_signature", f"Unsupported algorithm: {key.algorithm}")


@dataclass(frozen=True)
class EffectiveDecisionState:
    """Result of Phase A chain verification + Phase B state folding at `now`."""

    ok: bool
    status: str  # "active" | "stopped" | "suspended" | "offboarded"
    code: str
    detail: str = ""
    employee: str | None = None
    employee_id: str | None = None
    highest_seq: int = 0
    latest_hire: dict[str, Any] | None = None
    autonomy_level: str = "probation"
    monthly_budget_usd: Decimal = Decimal("0")
    widening_valid_until: int | None = None
    widening_rejected_reason: str = ""
    resume_count_applied: int = 0
    budget_widening_required: bool = False


def read_offboarded_ids(offboarded_ids_path: Path) -> set[str]:
    """Read retired `employee_id` tombstones strictly via `O_NOFOLLOW`."""
    try:
        raw = _read_text_nofollow(offboarded_ids_path)
    except FileNotFoundError:
        return set()
    ids: set[str] = set()
    for line_no, line in enumerate(raw.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError as exc:
            raise SigningError("corrupt_tombstones", f"Malformed offboarded-ids.jsonl line {line_no}: {exc}") from exc
        eid = obj.get("employee_id") if isinstance(obj, dict) else None
        if not isinstance(eid, str) or not eid:
            raise SigningError("corrupt_tombstones", f"Invalid offboarded-ids.jsonl line {line_no}")
        ids.add(eid)
    return ids


def _record_has_offboard_cert(
    records_dir: Path,
    employee: str | None,
    employee_id: str | None,
    *,
    verifier: DecisionVerifier | None = None,
    now: int | None = None,
) -> bool:
    if not employee or not employee_id:
        return False
    try:
        validate_safe_identifier(employee, "employee")
        validate_safe_identifier(employee_id, "employee_id")
    except SigningError:
        return False
    emp_dir = records_dir / employee / employee_id
    if not emp_dir.exists() or emp_dir.is_symlink():
        return False
    for name in ("offboard.cert.json", "offboard-certificate.json"):
        p = emp_dir / name
        if not p.exists():
            continue
        try:
            doc = json.loads(_read_text_nofollow(p))
        except (SigningError, ValueError):
            continue
        if not isinstance(doc, dict):
            continue
        dec = doc.get("decision")
        if not isinstance(dec, dict) or dec.get("kind") != "offboard":
            continue
        if dec.get("employee") != employee or dec.get("employee_id") != employee_id:
            continue
        if verifier is not None:
            res = verifier.verify_envelope(dec, now=now)
            if not res.ok:
                continue
        return True
    return False


def check_first_widening_gate(
    *,
    payload: dict[str, Any],
    employee_id: str,
    latest_hire_issued_at: int,
    resumes_since_hire: int,
    task_counter: Callable[[str, int], int] | None = None,
    owner_verified_tasks_completed: int | None = None,
    owner_verified_suspensions_since_hire: int | None = None,
) -> tuple[bool, str]:
    """Enforce A1 §3.2 / owner decision 6 first-widening probation gate across issuance & verification."""
    if payload.get("autonomy_level") not in ("earned", "trusted"):
        return True, ""
    if owner_verified_tasks_completed is not None:
        tasks_done = int(owner_verified_tasks_completed)
    elif task_counter is not None:
        tasks_done = int(task_counter(employee_id, int(latest_hire_issued_at)))
    else:
        return (
            False,
            "Owner-verified completed task count (task-starts.db) is required to widen beyond probation",
        )

    susps = (
        int(owner_verified_suspensions_since_hire)
        if owner_verified_suspensions_since_hire is not None
        else int(payload.get("suspensions_since_hire", 0))
    )
    if (
        tasks_done < FIRST_WIDENING_MIN_TASKS
        or int(payload.get("tasks_completed", -1)) < FIRST_WIDENING_MIN_TASKS
        or susps > 0
        or int(payload.get("suspensions_since_hire", 0)) > 0
        or resumes_since_hire > 0
    ):
        return (
            False,
            f"First autonomy widening requires >= {FIRST_WIDENING_MIN_TASKS} verified completed probation tasks "
            f"and 0 suspensions since hire (got tasks={tasks_done}, suspensions={susps}, resumes={resumes_since_hire})",
        )
    return True, ""


class DecisionVerifier(SigningVerifier):
    """Verify owner-signed decision envelopes, chains, probation gates, and effective state (A1 §3.2)."""

    def __init__(
        self,
        keys_path: Path,
        *,
        expected_owner_uid: int | None = None,
        task_counter: Callable[[str, int], int] | None = None,
    ) -> None:
        self._keys_path = Path(keys_path)
        self._expected_owner_uid = expected_owner_uid
        self._task_counter = task_counter

    def owner_keys_path(self) -> Path:
        return self._keys_path

    def verify_envelope(
        self, envelope: dict[str, Any], *, now: int | None = None
    ) -> VerificationResult:
        now_ts = int(time.time()) if now is None else int(now)
        try:
            validate_envelope_schema(envelope)
            keys = load_owner_keys(self._keys_path, expected_owner_uid=self._expected_owner_uid)
            kid = str(envelope["key_id"])
            rec = keys.get(kid)
            if rec is None:
                return VerificationResult(ok=False, code="unknown_key", detail=f"Unknown key_id: {kid}")
            if rec.signer_kind != envelope["signer_kind"]:
                return VerificationResult(ok=False, code="invalid_signature", detail="signer_kind mismatch")
            if envelope["kind"] not in rec.allowed_kinds:
                return VerificationResult(
                    ok=False,
                    code="kind_not_allowed",
                    detail=f"Key {kid} is not allowed to sign {envelope['kind']!r}",
                )
            issued_at = int(envelope["issued_at"])
            seq = int(envelope["seq"])
            valid_until = envelope["valid_until"]
            if rec.revoked_at_seq is not None and seq > rec.revoked_at_seq:
                return VerificationResult(
                    ok=False,
                    code="revoked_key",
                    detail=f"Key {kid} was revoked at seq {rec.revoked_at_seq}",
                )
            if rec.revoked_at is not None:
                if issued_at >= rec.revoked_at:
                    return VerificationResult(ok=False, code="revoked_key", detail=f"Key {kid} was revoked")
                if valid_until is not None and int(valid_until) > rec.revoked_at and envelope["kind"] in ("widening", "resume"):
                    return VerificationResult(
                        ok=False,
                        code="revoked_key",
                        detail=f"Key {kid} was revoked before envelope valid_until",
                    )
            if issued_at > now_ts + MAX_CLOCK_SKEW_SECONDS:
                return VerificationResult(
                    ok=False,
                    code="clock_skew",
                    detail=f"Envelope issued_at={issued_at} exceeds clock skew limit at now={now_ts}",
                )
            _verify_signature_for_key(rec, canonical_signed_bytes(envelope), str(envelope["signature"]))
            return VerificationResult(ok=True, code="ok", highest_seq=seq)
        except SigningError as exc:
            return VerificationResult(ok=False, code=exc.code, detail=str(exc))

    def verify_chain(
        self, envelopes: list[dict[str, Any]], *, now: int | None = None
    ) -> VerificationResult:
        now_ts = int(time.time()) if now is None else int(now)
        if not envelopes:
            return VerificationResult(ok=True, code="ok", highest_seq=0)
        chain_emp: str | None = None
        chain_emp_id: str | None = None
        prev_hash = GENESIS_PREV_HASH
        prev_issued_at = 0
        expected_seq = 1
        for idx, env in enumerate(envelopes):
            res = self.verify_envelope(env, now=now_ts)
            if not res.ok:
                return VerificationResult(ok=False, code=res.code, detail=res.detail, highest_seq=expected_seq - 1)
            if idx == 0:
                chain_emp = env["employee"]
                chain_emp_id = env["employee_id"]
            elif env["employee"] != chain_emp or env["employee_id"] != chain_emp_id:
                return VerificationResult(
                    ok=False,
                    code="identity_mismatch",
                    detail="Envelope employee/employee_id does not match chain",
                    highest_seq=expected_seq - 1,
                )
            if env["seq"] != expected_seq:
                return VerificationResult(
                    ok=False,
                    code="seq_gap_or_replay",
                    detail=f"Expected seq {expected_seq}, got {env['seq']}",
                    highest_seq=expected_seq - 1,
                )
            if idx > 0 and int(env["issued_at"]) < prev_issued_at:
                return VerificationResult(
                    ok=False,
                    code="non_monotonic_issued_at",
                    detail=f"Envelope issued_at={env['issued_at']} < previous issued_at={prev_issued_at}",
                    highest_seq=expected_seq - 1,
                )
            if env["prev_hash"] != prev_hash:
                return VerificationResult(
                    ok=False,
                    code="prev_hash_mismatch",
                    detail=f"prev_hash mismatch at seq {expected_seq}",
                    highest_seq=expected_seq - 1,
                )
            prev_hash = envelope_line_sha256(env)
            prev_issued_at = int(env["issued_at"])
            expected_seq += 1
        return VerificationResult(ok=True, code="ok", highest_seq=expected_seq - 1)

    def load_and_verify_decisions_file(
        self,
        decisions_path: Path,
        *,
        now: int | None = None,
        expected_owner_uid: int | None = None,
    ) -> tuple[VerificationResult, list[dict[str, Any]]]:
        """Strictly load `decisions.jsonl` from `seq == 1` and Phase-A verify the entire chain."""
        uid = expected_owner_uid if expected_owner_uid is not None else self._expected_owner_uid
        try:
            raw = _read_text_nofollow(decisions_path, expected_owner_uid=uid, max_mode=0o640)
        except FileNotFoundError:
            return VerificationResult(ok=True, code="ok", highest_seq=0), []
        except SigningError as exc:
            return VerificationResult(ok=False, code=exc.code, detail=str(exc)), []

        envelopes: list[dict[str, Any]] = []
        lines = raw.splitlines()
        for line_no, line in enumerate(lines, 1):
            if not line.strip():
                return VerificationResult(
                    ok=False, code="invalid_schema", detail=f"Blank line in decisions.jsonl line {line_no}"
                ), []
            try:
                env = json.loads(line)
            except ValueError as exc:
                return VerificationResult(
                    ok=False, code="invalid_schema", detail=f"Malformed JSON in decisions.jsonl line {line_no}: {exc}"
                ), []
            envelopes.append(env)
        res = self.verify_chain(envelopes, now=now)
        return res, envelopes if res.ok else []

    def evaluate_effective_state(
        self,
        envelopes: list[dict[str, Any]],
        *,
        now: int | None = None,
        offboarded_ids_path: Path | None = None,
        records_dir: Path | None = None,
        owner_verified_tasks_completed: int | None = None,
        owner_verified_suspensions_since_hire: int | None = None,
        has_post_widening_suspension_or_failed_eval: bool = False,
    ) -> EffectiveDecisionState:
        """Run Phase A verification then Phase B effective-state fold at `now`."""
        now_ts = int(time.time()) if now is None else int(now)
        phase_a = self.verify_chain(envelopes, now=now_ts)
        if not phase_a.ok:
            return EffectiveDecisionState(
                ok=False,
                status="suspended",
                code=phase_a.code,
                detail=phase_a.detail,
                highest_seq=phase_a.highest_seq,
            )
        if not envelopes:
            return EffectiveDecisionState(
                ok=False,
                status="stopped",
                code="missing_hire",
                detail="No hire record present",
                highest_seq=0,
            )
        emp = envelopes[0]["employee"]
        emp_id = envelopes[0]["employee_id"]

        # Step 1: permanent offboard checks
        if any(e["kind"] == "offboard" for e in envelopes):
            return EffectiveDecisionState(
                ok=False,
                status="offboarded",
                code="offboarded",
                detail="Employee has an offboard record",
                employee=emp,
                employee_id=emp_id,
                highest_seq=phase_a.highest_seq,
            )
        if offboarded_ids_path is not None:
            try:
                retired = read_offboarded_ids(offboarded_ids_path)
            except SigningError as exc:
                return EffectiveDecisionState(
                    ok=False,
                    status="suspended",
                    code=exc.code,
                    detail=str(exc),
                    employee=emp,
                    employee_id=emp_id,
                    highest_seq=phase_a.highest_seq,
                )
            if emp_id and emp_id in retired:
                return EffectiveDecisionState(
                    ok=False,
                    status="offboarded",
                    code="offboarded",
                    detail="employee_id is retired in offboarded-ids.jsonl",
                    employee=emp,
                    employee_id=emp_id,
                    highest_seq=phase_a.highest_seq,
                )
        if records_dir is not None and _record_has_offboard_cert(records_dir, emp, emp_id, verifier=self, now=now_ts):
            return EffectiveDecisionState(
                ok=False,
                status="offboarded",
                code="offboarded",
                detail="Completed offboard certificate exists in records folder",
                employee=emp,
                employee_id=emp_id,
                highest_seq=phase_a.highest_seq,
            )

        # Step 2: effective hire
        hires = [e for e in envelopes if e["kind"] == "hire"]
        if not hires:
            return EffectiveDecisionState(
                ok=False,
                status="stopped",
                code="missing_hire",
                detail="No hire decision found",
                employee=emp,
                employee_id=emp_id,
                highest_seq=phase_a.highest_seq,
            )
        latest_hire = hires[-1]
        if now_ts >= int(latest_hire["valid_until"]):
            return EffectiveDecisionState(
                ok=False,
                status="stopped",
                code="hire_expired",
                detail="Hire valid_until has expired",
                employee=emp,
                employee_id=emp_id,
                highest_seq=phase_a.highest_seq,
                latest_hire=latest_hire,
            )

        # Step 3: baseline probation & widenings since latest_hire
        autonomy = "probation"
        budget_baseline = Decimal(latest_hire["payload"]["monthly_budget_usd"])
        budget = budget_baseline
        widening_until: int | None = None
        widening_rejected_reason = ""
        resumes_since_hire = 0
        budget_blocked_month: str | None = None
        budget_resume_seq = 0

        for env in envelopes:
            if int(env["seq"]) <= int(latest_hire["seq"]):
                continue
            if env["kind"] == "resume":
                resumes_since_hire += 1
                after_trig = str((env.get("payload") or {}).get("after_trigger") or "")
                if after_trig == "budget":
                    budget_blocked_month = time.strftime("%Y-%m", time.localtime(int(env["issued_at"])))
                    budget_resume_seq = int(env["seq"])
                # Any suspension/resume drops autonomy AND budget back to hire baseline (A1 §3.3 / E6)
                autonomy = "probation"
                budget = budget_baseline
                widening_until = None
                continue
            if env["kind"] == "widening":
                payload = env["payload"]
                target_level = payload["autonomy_level"]
                ok_gate, gate_msg = check_first_widening_gate(
                    payload=payload,
                    employee_id=emp_id or "",
                    latest_hire_issued_at=int(latest_hire["issued_at"]),
                    resumes_since_hire=resumes_since_hire,
                    task_counter=self._task_counter,
                    owner_verified_tasks_completed=owner_verified_tasks_completed,
                    owner_verified_suspensions_since_hire=owner_verified_suspensions_since_hire,
                )
                if not ok_gate:
                    widening_rejected_reason = f"probation_gate_failed: {gate_msg}"
                    continue
                # Apply widening only if still valid at now and no later resume clears it
                if now_ts < int(env["valid_until"]):
                    autonomy = target_level
                    widening_until = int(env["valid_until"])
                    if payload.get("budget_usd") is not None:
                        new_budget = Decimal(payload["budget_usd"])
                        if budget_blocked_month is not None and int(env["seq"]) > budget_resume_seq and new_budget > budget_baseline:
                            budget_blocked_month = None
                        budget = new_budget
                else:
                    # Expired widening automatically drops back to probation and hire baseline budget
                    autonomy = "probation"
                    budget = budget_baseline
                    widening_until = None

        if has_post_widening_suspension_or_failed_eval:
            autonomy = "probation"
            budget = budget_baseline
            widening_until = None

        cur_month = time.strftime("%Y-%m", time.localtime(now_ts))
        budget_widening_req = bool(budget_blocked_month is not None and budget_blocked_month == cur_month)

        return EffectiveDecisionState(
            ok=True,
            status="active",
            code="ok",
            employee=emp,
            employee_id=emp_id,
            highest_seq=phase_a.highest_seq,
            latest_hire=latest_hire,
            autonomy_level=autonomy,
            monthly_budget_usd=budget,
            widening_valid_until=widening_until,
            widening_rejected_reason=widening_rejected_reason,
            resume_count_applied=resumes_since_hire,
            budget_widening_required=budget_widening_req,
        )

    def validate_incoming_decision(
        self,
        envelope: dict[str, Any],
        *,
        highest_seq: int,
        last_line_sha256: str,
        employee: str | None,
        employee_id: str | None,
        now: int | None = None,
        prev_issued_at: int | None = None,
        suspension_count: int = 0,
        suspension_since: int | None = None,
        offboarded_ids_path: Path | None = None,
        latest_hire_issued_at: int | None = None,
        resumes_since_hire: int = 0,
        owner_verified_tasks_completed: int | None = None,
        owner_verified_suspensions_since_hire: int | None = None,
    ) -> VerificationResult:
        """Validate a single new envelope before applying/appending (blocks replay, backdating, stale resume, & widening bypass)."""
        now_ts = int(time.time()) if now is None else int(now)
        res = self.verify_envelope(envelope, now=now_ts)
        if not res.ok:
            return res
        if int(envelope["seq"]) <= highest_seq or int(envelope["seq"]) != highest_seq + 1:
            return VerificationResult(
                ok=False,
                code="seq_replay",
                detail=f"Expected next seq {highest_seq + 1}, got {envelope['seq']}",
                highest_seq=highest_seq,
            )
        if prev_issued_at is not None and int(envelope["issued_at"]) < int(prev_issued_at):
            return VerificationResult(
                ok=False,
                code="non_monotonic_issued_at",
                detail=f"Envelope issued_at={envelope['issued_at']} < previous issued_at={prev_issued_at}",
                highest_seq=highest_seq,
            )
        if envelope["prev_hash"] != last_line_sha256:
            return VerificationResult(
                ok=False,
                code="prev_hash_mismatch",
                detail="Envelope prev_hash does not chain cleanly to current tip",
                highest_seq=highest_seq,
            )
        if envelope["employee"] != employee or envelope["employee_id"] != employee_id:
            return VerificationResult(
                ok=False,
                code="identity_mismatch",
                detail="Envelope identity mismatch",
                highest_seq=highest_seq,
            )
        if offboarded_ids_path is not None and employee_id:
            if employee_id in read_offboarded_ids(offboarded_ids_path):
                return VerificationResult(
                    ok=False,
                    code="offboarded",
                    detail="Refusing decision for retired employee_id",
                    highest_seq=highest_seq,
                )
        if envelope["kind"] == "widening":
            ok_gate, gate_msg = check_first_widening_gate(
                payload=envelope["payload"],
                employee_id=employee_id or "",
                latest_hire_issued_at=latest_hire_issued_at or 0,
                resumes_since_hire=resumes_since_hire,
                task_counter=self._task_counter,
                owner_verified_tasks_completed=owner_verified_tasks_completed,
                owner_verified_suspensions_since_hire=owner_verified_suspensions_since_hire,
            )
            if not ok_gate:
                return VerificationResult(
                    ok=False, code="probation_gate_failed", detail=gate_msg, highest_seq=highest_seq
                )
        if envelope["kind"] == "resume":
            if now_ts >= int(envelope["valid_until"]):
                return VerificationResult(
                    ok=False, code="resume_expired", detail="Resume window expired", highest_seq=highest_seq
                )
            p = envelope["payload"]
            if int(p["resumes_suspension_count"]) != int(suspension_count):
                return VerificationResult(
                    ok=False,
                    code="stale_resume",
                    detail=(
                        f"resumes_suspension_count={p['resumes_suspension_count']} does not match "
                        f"current suspension count {suspension_count}"
                    ),
                    highest_seq=highest_seq,
                )
            if suspension_since is not None and int(p["resumes_since"]) != int(suspension_since):
                return VerificationResult(
                    ok=False,
                    code="stale_resume",
                    detail="resumes_since does not match current suspension timestamp",
                    highest_seq=highest_seq,
                )
        return VerificationResult(ok=True, code="ok", highest_seq=int(envelope["seq"]))


class DecisionSigner:
    """Owner-side decision issuer and append-only chain writer."""

    def __init__(
        self,
        key_store: KeyStore,
        verifier: SigningVerifier,
        *,
        task_counter: Callable[[str, int], int] | None = None,
    ) -> None:
        self._key_store = key_store
        self._verifier = verifier
        self._task_counter = task_counter or getattr(verifier, "_task_counter", None)

    def sign_envelope(
        self,
        *,
        kind: str,
        employee: str | None,
        employee_id: str | None,
        seq: int,
        prev_hash: str,
        issued_at: int,
        valid_until: int | None,
        payload: dict[str, Any],
        key_id: str,
    ) -> dict[str, Any]:
        """Construct and Ed25519-sign one envelope, checking schema, revocation, and signature locally."""
        keys = load_owner_keys(self._verifier.owner_keys_path())
        rec = keys.get(key_id)
        if rec is None or rec.algorithm != "ed25519":
            raise SigningError("unknown_key", f"Ed25519 signing key not registered: {key_id}")
        if (rec.revoked_at is not None and issued_at >= rec.revoked_at) or (
            rec.revoked_at_seq is not None and int(seq) > rec.revoked_at_seq
        ):
            raise SigningError("revoked_key", f"Cannot sign with revoked key {key_id}")
        if kind not in rec.allowed_kinds:
            raise SigningError("kind_not_allowed", f"Key {key_id} is not allowed to sign {kind!r}")
        raw_priv = self._key_store.get_private_key(key_id)
        if not raw_priv:
            raise SigningError("key_unavailable", f"Private key not available in key store for {key_id}")
        priv = ed25519.Ed25519PrivateKey.from_private_bytes(raw_priv)
        env: dict[str, Any] = {
            "version": 1,
            "kind": kind,
            "employee": employee,
            "employee_id": employee_id,
            "seq": seq,
            "prev_hash": prev_hash,
            "issued_at": issued_at,
            "valid_until": valid_until,
            "payload": payload,
            "key_id": key_id,
            "signer_kind": rec.signer_kind,
            "signature": "placeholder",
        }
        validate_envelope_schema(env)
        sig = priv.sign(canonical_signed_bytes(env))
        env["signature"] = b64u_encode(sig)
        return env

    def append_decision(
        self,
        decisions_path: Path,
        *,
        kind: str,
        employee: str | None,
        employee_id: str | None,
        valid_until: int | None,
        payload: dict[str, Any],
        key_id: str,
        now: int | None = None,
        offboarded_ids_path: Path | None = None,
        owner_verified_tasks_completed: int | None = None,
        owner_verified_suspensions_since_hire: int | None = None,
    ) -> dict[str, Any]:
        """Verify existing chain, enforce issuance gates (offboarded ID & 20-task probation), sign, and fsync-append."""
        now_ts = int(time.time()) if now is None else int(now)
        if (
            kind != "offboard"
            and offboarded_ids_path is not None
            and employee_id
            and employee_id in read_offboarded_ids(offboarded_ids_path)
        ):
            raise SigningError("offboarded", f"Cannot sign {kind} for retired employee_id {employee_id}")

        decisions_path.parent.mkdir(parents=True, exist_ok=True)
        with exclusive_lock(decisions_path.parent / f".{decisions_path.name}.lock"):
            if isinstance(self._verifier, DecisionVerifier):
                res, chain = self._verifier.load_and_verify_decisions_file(decisions_path, now=now_ts)
            else:
                raw = _read_text_nofollow(decisions_path) if decisions_path.exists() else ""
                chain = [json.loads(ln) for ln in raw.splitlines() if ln.strip()]
                res = self._verifier.verify_chain(chain, now=now_ts)
            if not res.ok:
                raise SigningError(res.code, f"Existing decision chain failed verification: {res.detail}")
            if any(e["kind"] == "offboard" for e in chain) and kind in ("hire", "widening", "resume", "offboard"):
                raise SigningError("offboarded", "Decision chain already contains an offboard entry")

            if kind == "widening" and payload.get("autonomy_level") in ("earned", "trusted"):
                hires = [e for e in chain if e["kind"] == "hire"]
                if not hires:
                    raise SigningError("missing_hire", "Cannot widen autonomy without an active hire record")
                latest_hire = hires[-1]
                latest_hire_seq = int(latest_hire["seq"])
                resumes_since_hire = sum(1 for e in chain if int(e["seq"]) > latest_hire_seq and e["kind"] == "resume")
                ok_gate, gate_msg = check_first_widening_gate(
                    payload=payload,
                    employee_id=employee_id or "",
                    latest_hire_issued_at=int(latest_hire["issued_at"]),
                    resumes_since_hire=resumes_since_hire,
                    task_counter=self._task_counter,
                    owner_verified_tasks_completed=owner_verified_tasks_completed,
                    owner_verified_suspensions_since_hire=owner_verified_suspensions_since_hire,
                )
                if not ok_gate:
                    raise SigningError("probation_gate_failed", gate_msg)

            if chain:
                seq = int(chain[-1]["seq"]) + 1
                prev_hash = envelope_line_sha256(chain[-1])
            else:
                seq = 1
                prev_hash = GENESIS_PREV_HASH

            env = self.sign_envelope(
                kind=kind,
                employee=employee,
                employee_id=employee_id,
                seq=seq,
                prev_hash=prev_hash,
                issued_at=now_ts,
                valid_until=valid_until,
                payload=payload,
                key_id=key_id,
            )
            line = canonical_json_bytes(env, strip_signature=False).decode("utf-8") + "\n"
            fd = os.open(decisions_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | _O_NOFOLLOW, 0o640)
            wrapped = False
            try:
                with os.fdopen(fd, "a", encoding="utf-8") as fh:
                    wrapped = True
                    fh.write(line)
                    fh.flush()
                    _full_fsync_fd(fh.fileno())
            finally:
                if not wrapped:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
            fsync_parent_dir(decisions_path)
            return env


class EmployeeSigningHook(SigningHook):
    """L2 offboarding `SigningHook` implementation writing signed `offboard` entry & retirement tombstone."""

    def __init__(
        self,
        *,
        signer: DecisionSigner,
        key_id: str,
        decisions_path_for_employee: Any,
        offboarded_ids_path: Path,
        records_dir: Path | None = None,
    ) -> None:
        self._signer = signer
        self._key_id = key_id
        self._decisions_path_for_employee = decisions_path_for_employee
        self._offboarded_ids_path = Path(offboarded_ids_path)
        self._records_dir = Path(records_dir) if records_dir is not None else None

    def sign_offboard_certificate(self, employee_id: str, certificate: dict[str, Any]) -> OffboardHookResult:
        try:
            validate_safe_identifier(employee_id, "employee_id")
            employee = validate_safe_identifier(
                certificate.get("employee") or certificate.get("slug") or "",
                "certificate.employee",
            )
            checks_passed = certificate.get("checks_passed")
            if not _checks_passed_valid(checks_passed):
                return OffboardHookResult(ok=False, detail="certificate checks_passed must be explicitly passing")
            plan_sha = str(certificate.get("plan_sha256") or "")
            archive_sha = str(certificate.get("archive_sha256") or "")
            audit_shas = [str(x) for x in certificate.get("audit_sha256s", [])]
            decisions_path = Path(self._decisions_path_for_employee(employee))

            # Idempotent retry recovery: reuse matching offboard decision ONLY if plan, archive, audits, and checks match!
            env: dict[str, Any] | None = None
            if decisions_path.exists():
                verifier = self._signer._verifier
                if isinstance(verifier, DecisionVerifier):
                    res, existing_chain = verifier.load_and_verify_decisions_file(decisions_path)
                    if not res.ok:
                        return OffboardHookResult(ok=False, detail=f"Existing chain invalid: {res.detail}")
                    existing_off = [
                        e
                        for e in existing_chain
                        if e["kind"] == "offboard"
                        and e.get("employee") == employee
                        and e.get("employee_id") == employee_id
                    ]
                    if existing_off:
                        cand = existing_off[-1]
                        c_pld = cand.get("payload") or {}
                        if (
                            c_pld.get("plan_sha256") != plan_sha
                            or c_pld.get("archive_sha256") != archive_sha
                            or c_pld.get("audit_sha256s") != audit_shas
                            or c_pld.get("checks_passed") != checks_passed
                        ):
                            return OffboardHookResult(
                                ok=False,
                                detail="Conflicting offboard decision already exists for employee_id with different plan/archive/audit digest",
                            )
                        env = cand

            if env is None:
                payload = {
                    "install_or_employee_id": employee_id,
                    "reason": str(certificate.get("reason") or "offboarded"),
                    "plan_sha256": plan_sha,
                    "archive_sha256": archive_sha,
                    "audit_sha256s": audit_shas,
                    "checks_passed": checks_passed,
                }
                env = self._signer.append_decision(
                    decisions_path,
                    kind="offboard",
                    employee=employee,
                    employee_id=employee_id,
                    valid_until=None,
                    payload=payload,
                    key_id=self._key_id,
                    offboarded_ids_path=self._offboarded_ids_path,
                )

            existing_retired = (
                read_offboarded_ids(self._offboarded_ids_path) if self._offboarded_ids_path.exists() else set()
            )
            if employee_id not in existing_retired:
                self._offboarded_ids_path.parent.mkdir(parents=True, exist_ok=True)
                tombstone = {
                    "employee_id": employee_id,
                    "employee": employee,
                    "offboarded_at": env["issued_at"],
                    "decision_seq": env["seq"],
                    "decision_sha256": envelope_line_sha256(env),
                }
                fd = os.open(
                    self._offboarded_ids_path,
                    os.O_WRONLY | os.O_APPEND | os.O_CREAT | _O_NOFOLLOW,
                    0o600,
                )
                wrapped = False
                try:
                    with os.fdopen(fd, "a", encoding="utf-8") as fh:
                        wrapped = True
                        fh.write(json.dumps(tombstone, sort_keys=True, separators=(",", ":")) + "\n")
                        fh.flush()
                        _full_fsync_fd(fh.fileno())
                finally:
                    if not wrapped:
                        try:
                            os.close(fd)
                        except OSError:
                            pass
                fsync_parent_dir(self._offboarded_ids_path)

            if self._records_dir is not None:
                cert_path = self._records_dir / employee / employee_id / "offboard.cert.json"
                _atomic_write_text(
                    cert_path,
                    json.dumps({"certificate": certificate, "decision": env}, indent=2, sort_keys=True) + "\n",
                    0o600,
                )
            return OffboardHookResult(ok=True, detail="signed offboard decision and recorded tombstone", items=(employee_id,))
        except Exception as exc:  # noqa: BLE001
            return OffboardHookResult(ok=False, detail=str(exc))
