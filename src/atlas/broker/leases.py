"""AES-256-GCM encrypted write-ahead lease store & 401-verified revocation (A2 §§6.1–6.4, 13.1, 13.4)."""
from __future__ import annotations

import base64
import errno
import http.client
import json
import os
import ssl
import stat
import sys
import tempfile
import threading
import time
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

BROKER_KEYRING_SERVICE = "atlas-broker"
BROKER_KEK_ACCOUNT = "broker-lease-kek"
DEFAULT_READ_LEASE_TTL_SECONDS = 600.0
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


class LeaseRecoveryError(RuntimeError):
    """Raised fail-closed when an unrevoked lease cannot be decrypted or 401-verified."""

    def __init__(self, lease_id: str, message: str) -> None:
        self.lease_id = lease_id
        super().__init__(f"{lease_id}: {message}")


class LeaseRevocationError(LeaseRecoveryError):
    """Raised when token revocation fails HTTP 401 verification."""


@runtime_checkable
class KekStore(Protocol):
    """32-byte AES-256-GCM Key-Encryption Key store (`broker-lease-kek`)."""

    def get_kek(self) -> bytes | None: ...

    def ensure_kek(self) -> bytes: ...


class KeychainKekStore:
    """Store 32-byte `broker-lease-kek` strictly inside the owner login keychain (`atlas-broker`)."""

    def __init__(
        self,
        service: str = BROKER_KEYRING_SERVICE,
        account: str = BROKER_KEK_ACCOUNT,
    ) -> None:
        self.service = service
        self.account = account

    def _keyring(self):
        import keyring

        return keyring

    def get_kek(self) -> bytes | None:
        val = self._keyring().get_password(self.service, self.account)
        if not val:
            return None
        raw = base64.urlsafe_b64decode(val.encode("ascii"))
        if len(raw) != 32:
            raise ValueError("Invalid broker-lease-kek length in keychain")
        return raw

    def ensure_kek(self) -> bytes:
        existing = self.get_kek()
        if existing is not None:
            return existing
        raw = os.urandom(32)
        self._keyring().set_password(
            self.service,
            self.account,
            base64.urlsafe_b64encode(raw).decode("ascii"),
        )
        return raw


class InMemoryKekStore:
    """In-memory 32-byte KEK provider for isolated tests."""

    def __init__(self, key: bytes | None = None) -> None:
        self._key: bytes | None = bytes(key) if key is not None else os.urandom(32)

    def drop_key(self) -> None:
        """Simulate locked/unavailable keychain KEK."""
        self._key = None

    def get_kek(self) -> bytes | None:
        return self._key

    def ensure_kek(self) -> bytes:
        if self._key is None:
            raise RuntimeError("broker-lease-kek unavailable")
        return self._key


@runtime_checkable
class RevocationHttpClient(Protocol):
    """GitHub token revocation & raw HTTP 401 verification client seam."""

    def revoke_installation_token(self, token: str) -> int: ...

    def verify_revoked_401(self, token: str) -> int: ...


class UrllibRevocationHttpClient:
    """Real HTTP revocation client calling DELETE /installation/token and GET /installation/repositories."""

    def __init__(self, api_base: str = "https://api.github.com", *, timeout_s: float = 10.0) -> None:
        self.api_base = api_base.rstrip("/")
        self.timeout_s = float(timeout_s)

    def _raw_status(self, method: str, path: str, token: str) -> int:
        parts = urllib.parse.urlsplit(f"{self.api_base}{path}")
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError(f"Unsupported revocation URL scheme: {self.api_base!r}")
        host = parts.hostname
        port = parts.port or (443 if parts.scheme == "https" else 80)
        req_target = parts.path or "/"
        if parts.query:
            req_target = f"{req_target}?{parts.query}"
        conn: http.client.HTTPConnection
        if parts.scheme == "https":
            conn = http.client.HTTPSConnection(host, port, timeout=self.timeout_s, context=ssl.create_default_context())
        else:
            conn = http.client.HTTPConnection(host, port, timeout=self.timeout_s)
        try:
            conn.request(
                method,
                req_target,
                headers={
                    "Authorization": f"token {token}",
                    "Accept": "application/vnd.github+json",
                    "User-Agent": "atlas-broker",
                },
            )
            resp = conn.getresponse()
            resp.read(4096)
            return int(resp.status)
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def revoke_installation_token(self, token: str) -> int:
        return self._raw_status("DELETE", "/installation/token", token)

    def verify_revoked_401(self, token: str) -> int:
        return self._raw_status("GET", "/installation/repositories", token)


@dataclass
class _CachedReadLease:
    lease_id: str
    employee: str
    employee_id: str
    task_id: str
    session_id: str
    lifecycle_gen: int
    repo: str
    permissions_key: str
    token: str
    expires_at: float
    last_used_at: float


def _read_text_nofollow(path: Path) -> str:
    fd = os.open(path, os.O_RDONLY | _O_NOFOLLOW)
    wrapped = False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Expected regular file at {path}")
        if (st.st_mode & 0o177) != 0:
            raise PermissionError(f"Lease store file {path} must be owner-only (<=0600)")
        with os.fdopen(fd, "r", encoding="utf-8", errors="strict") as fh:
            wrapped = True
            return fh.read()
    finally:
        if not wrapped:
            try:
                os.close(fd)
            except OSError:
                pass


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


def _atomic_write_json_0600(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = (json.dumps(data, indent=2, sort_keys=True) + "\n").encode("utf-8")
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    wrapped = False
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as fh:
            wrapped = True
            fh.write(raw)
            fh.flush()
            _full_fsync_fd(fh.fileno())
        os.replace(tmp, path)
        dfd = os.open(path.parent, os.O_RDONLY | _O_NOFOLLOW)
        try:
            _full_fsync_fd(dfd)
        finally:
            os.close(dfd)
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


class LeaseStore:
    """Owner-only write-ahead encrypted lease store (`broker-leases.enc` + `broker-leases.jsonl`)."""

    def __init__(
        self,
        control_dir: Path,
        kek_store: KekStore,
        *,
        read_cache_ttl_s: float = DEFAULT_READ_LEASE_TTL_SECONDS,
    ) -> None:
        self.control_dir = Path(control_dir)
        self.enc_path = self.control_dir / "broker-leases.enc"
        self.jsonl_path = self.control_dir / "broker-leases.jsonl"
        self.kek_store = kek_store
        self.read_cache_ttl_s = float(read_cache_ttl_s)
        self._lock = threading.Lock()
        self._read_cache: dict[tuple[str, str, str, int, str, str], _CachedReadLease] = {}

    def _load_enc_unlocked(self) -> dict[str, dict[str, Any]]:
        if not self.enc_path.exists():
            return {}
        try:
            doc = json.loads(_read_text_nofollow(self.enc_path))
        except Exception as exc:  # noqa: BLE001
            raise LeaseRecoveryError("<store>", f"Corrupt broker-leases.enc: {exc}") from exc
        if not isinstance(doc, dict) or doc.get("version") != 1 or not isinstance(doc.get("leases"), dict):
            raise LeaseRecoveryError("<store>", "Invalid broker-leases.enc schema")
        return dict(doc["leases"])

    def _save_enc_unlocked(self, entries: dict[str, dict[str, Any]]) -> None:
        _atomic_write_json_0600(self.enc_path, {"version": 1, "leases": entries})

    def _append_jsonl_unlocked(self, event: dict[str, Any]) -> None:
        self.jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        line = (json.dumps(event, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
        fd = os.open(self.jsonl_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | _O_NOFOLLOW, 0o600)
        wrapped = False
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as fh:
                wrapped = True
                fh.write(line)
                fh.flush()
                _full_fsync_fd(fh.fileno())
            dfd = os.open(self.jsonl_path.parent, os.O_RDONLY | _O_NOFOLLOW)
            try:
                _full_fsync_fd(dfd)
            finally:
                os.close(dfd)
        finally:
            if not wrapped:
                try:
                    os.close(fd)
                except OSError:
                    pass

    def _decrypt_entry(self, lease_id: str, employee_id: str, enc_entry: dict[str, Any]) -> str:
        kek = self.kek_store.get_kek()
        if kek is None:
            raise LeaseRecoveryError(lease_id, "broker-lease-kek is unavailable in owner keychain")
        try:
            nonce = base64.urlsafe_b64decode(str(enc_entry["nonce"]).encode("ascii"))
            ct = base64.urlsafe_b64decode(str(enc_entry["ciphertext"]).encode("ascii"))
            aad = f"{employee_id}|{lease_id}".encode("utf-8")
            plain = AESGCM(kek).decrypt(nonce, ct, aad)
            return plain.decode("utf-8")
        except (KeyError, ValueError, InvalidTag, UnicodeDecodeError) as exc:
            raise LeaseRecoveryError(lease_id, f"AES-GCM decrypt/auth failed: {exc}") from exc

    def record_minted_lease(
        self,
        *,
        lease_id: str,
        employee: str,
        employee_id: str,
        task_id: str,
        session_id: str,
        lifecycle_gen: int,
        connector: str,
        repos: list[str],
        permissions: dict[str, str],
        token: str,
        issued_at: float,
        expires_at: float,
        cache_read_only: bool = False,
    ) -> tuple[bool, str | None]:
        """Encrypt token under AES-256-GCM write-ahead into `broker-leases.enc` then append metadata line.

        Returns `(cached_in_read_cache, displaced_expired_lease_id)`. If a live concurrent cached read
        lease already occupies the same slot, the existing slot is preserved so the caller revokes its
        own ephemeral token instead of orphaning the displaced lease.
        """
        kek = self.kek_store.ensure_kek()
        nonce = os.urandom(12)
        aad = f"{employee_id}|{lease_id}".encode("utf-8")
        ct = AESGCM(kek).encrypt(nonce, token.encode("utf-8"), aad)
        enc_entry = {
            "employee_id": employee_id,
            "task_id": task_id,
            "nonce": base64.urlsafe_b64encode(nonce).decode("ascii"),
            "ciphertext": base64.urlsafe_b64encode(ct).decode("ascii"),
        }
        meta = {
            "event": "mint",
            "lease_id": lease_id,
            "employee": employee,
            "employee_id": employee_id,
            "task_id": task_id,
            "session_id": session_id,
            "lifecycle_gen": int(lifecycle_gen),
            "connector": connector,
            "repos": list(repos),
            "permissions": dict(permissions),
            "issued_at": float(issued_at),
            "expires_at": float(expires_at),
            "revoked_at": None,
            "verified_401": False,
        }
        cached_in_cache = False
        displaced_expired_lid: str | None = None
        with self._lock:
            entries = self._load_enc_unlocked()
            entries[lease_id] = enc_entry
            self._save_enc_unlocked(entries)
            self._append_jsonl_unlocked(meta)
            if cache_read_only and len(repos) == 1:
                perm_key = json.dumps(permissions, sort_keys=True, separators=(",", ":"))
                ckey = (employee_id, task_id, session_id, int(lifecycle_gen), repos[0], perm_key)
                existing = self._read_cache.get(ckey)
                now_ts = float(issued_at)
                new_entry = _CachedReadLease(
                    lease_id=lease_id,
                    employee=employee,
                    employee_id=employee_id,
                    task_id=task_id,
                    session_id=session_id,
                    lifecycle_gen=int(lifecycle_gen),
                    repo=repos[0],
                    permissions_key=perm_key,
                    token=token,
                    expires_at=float(expires_at),
                    last_used_at=now_ts,
                )
                if existing is not None and existing.lease_id != lease_id:
                    existing_live = (
                        (now_ts - existing.last_used_at) <= self.read_cache_ttl_s
                        and now_ts < (existing.expires_at - 30.0)
                    )
                    if not existing_live:
                        displaced_expired_lid = existing.lease_id
                        self._read_cache[ckey] = new_entry
                        cached_in_cache = True
                else:
                    self._read_cache[ckey] = new_entry
                    cached_in_cache = True
        return cached_in_cache, displaced_expired_lid

    def get_cached_read_lease(
        self,
        *,
        employee_id: str,
        task_id: str,
        session_id: str,
        lifecycle_gen: int,
        repo: str,
        permissions: dict[str, str],
        now: float | None = None,
    ) -> tuple[str, str] | None:
        """Return `(lease_id, token)` if a valid non-expired cached read-only lease matches all keys."""
        now_ts = time.time() if now is None else float(now)
        perm_key = json.dumps(permissions, sort_keys=True, separators=(",", ":"))
        ckey = (employee_id, task_id, session_id, int(lifecycle_gen), repo, perm_key)
        with self._lock:
            cached = self._read_cache.get(ckey)
            if cached is None:
                return None
            if (now_ts - cached.last_used_at) > self.read_cache_ttl_s or now_ts >= (cached.expires_at - 30.0):
                self._read_cache.pop(ckey, None)
                return None
            cached.last_used_at = now_ts
            return cached.lease_id, cached.token

    def cached_read_lease_ids(
        self,
        *,
        employee_id: str,
        task_id: str | None = None,
        expired_only: bool = False,
        now: float | None = None,
    ) -> list[str]:
        """Return matching cached read lease IDs (and pop them from the cache)."""
        now_ts = time.time() if now is None else float(now)
        out: list[str] = []
        with self._lock:
            for k in list(self._read_cache.keys()):
                item = self._read_cache[k]
                if item.employee_id != employee_id:
                    continue
                if task_id is not None and item.task_id != task_id:
                    continue
                if expired_only and (now_ts - item.last_used_at) <= self.read_cache_ttl_s and now_ts < (item.expires_at - 30.0):
                    continue
                self._read_cache.pop(k, None)
                out.append(item.lease_id)
        return out

    def _scan_leases_unlocked(self) -> dict[str, dict[str, Any]]:
        """Reconstruct latest state per `lease_id` from `broker-leases.jsonl` and `broker-leases.enc`."""
        leases: dict[str, dict[str, Any]] = {}
        if self.jsonl_path.exists():
            raw = _read_text_nofollow(self.jsonl_path)
            for line_no, line in enumerate(raw.splitlines(), 1):
                if not line.strip():
                    continue
                try:
                    ev = json.loads(line)
                except ValueError as exc:
                    raise LeaseRecoveryError("<store>", f"Malformed broker-leases.jsonl line {line_no}: {exc}") from exc
                lid = str(ev.get("lease_id") or "")
                if not lid:
                    raise LeaseRecoveryError("<store>", f"Missing lease_id on line {line_no}")
                if ev.get("event") == "mint":
                    leases[lid] = dict(ev)
                elif ev.get("event") == "revoke":
                    cur = leases.get(lid, {"lease_id": lid})
                    cur["revoked_at"] = ev.get("revoked_at")
                    cur["verified_401"] = bool(ev.get("verified_401"))
                    leases[lid] = cur
        enc_entries = self._load_enc_unlocked()
        for lid, enc_entry in enc_entries.items():
            if lid not in leases:
                leases[lid] = {
                    "lease_id": lid,
                    "employee_id": str(enc_entry.get("employee_id") or ""),
                    "task_id": str(enc_entry.get("task_id") or ""),
                    "verified_401": False,
                    "orphan_enc": True,
                    "has_ciphertext": True,
                }
            else:
                leases[lid]["has_ciphertext"] = True
        return leases

    def revoke_lease_verified_401(
        self,
        lease_id: str,
        *,
        revocation_client: RevocationHttpClient,
    ) -> bool:
        """Decrypt token, revoke + require raw HTTP 401, persist `verified_401: true`, then erase ciphertext."""
        with self._lock:
            leases = self._scan_leases_unlocked()
            meta = leases.get(lease_id)
            if meta is None:
                raise LeaseRecoveryError(lease_id, "Unknown lease_id in broker-leases.jsonl")
            entries = self._load_enc_unlocked()
            if meta.get("verified_401") is True:
                if lease_id in entries:
                    entries.pop(lease_id, None)
                    self._save_enc_unlocked(entries)
                return True
            employee_id = str(meta.get("employee_id") or "")
            enc_entry = entries.get(lease_id)
            if enc_entry is None:
                raise LeaseRecoveryError(lease_id, "Ciphertext missing in broker-leases.enc for unrevoked lease")
            token = self._decrypt_entry(lease_id, employee_id, enc_entry)
            # Evict any matching cached entry
            for k in list(self._read_cache.keys()):
                if self._read_cache[k].lease_id == lease_id:
                    self._read_cache.pop(k, None)

        # Network revocation & mandatory raw HTTP 401 probe OUTSIDE lock
        try:
            _del_code = revocation_client.revoke_installation_token(token)
        except Exception as exc:  # noqa: BLE001
            raise LeaseRevocationError(lease_id, f"DELETE /installation/token failed: {exc}") from exc
        try:
            probe_code = revocation_client.verify_revoked_401(token)
        except Exception as exc:  # noqa: BLE001
            raise LeaseRevocationError(lease_id, f"401 verification request failed: {exc}") from exc
        if probe_code != 401:
            raise LeaseRevocationError(
                lease_id, f"Token revocation verification returned HTTP {probe_code}, expected raw HTTP 401"
            )

        with self._lock:
            self._append_jsonl_unlocked(
                {
                    "event": "revoke",
                    "lease_id": lease_id,
                    "employee_id": employee_id,
                    "revoked_at": time.time(),
                    "verified_401": True,
                }
            )
            entries = self._load_enc_unlocked()
            if lease_id in entries:
                entries.pop(lease_id, None)
                self._save_enc_unlocked(entries)
        return True

    def unrevoked_lease_ids(self, *, employee_id: str | None = None, task_id: str | None = None) -> list[str]:
        """List all lease IDs lacking durable `verified_401: true` (or lingering ciphertext in `.enc`)."""
        with self._lock:
            leases = self._scan_leases_unlocked()
            out: list[str] = []
            for lid, meta in leases.items():
                if meta.get("verified_401") is True and not meta.get("has_ciphertext"):
                    continue
                if employee_id is not None and meta.get("employee_id") != employee_id:
                    continue
                if task_id is not None:
                    meta_tid = meta.get("task_id")
                    if not (meta.get("orphan_enc") and not meta_tid) and meta_tid != task_id:
                        continue
                out.append(lid)
            return out

    def recover_and_revoke_all(
        self,
        *,
        revocation_client: RevocationHttpClient,
        employee_id: str | None = None,
        task_id: str | None = None,
    ) -> list[str]:
        """Revoke & 401-verify every unrevoked lease without aborting on first failure."""
        lids = self.unrevoked_lease_ids(employee_id=employee_id, task_id=task_id)
        revoked: list[str] = []
        first_err: Exception | None = None
        first_failed_lid: str | None = None
        failed_details: list[str] = []
        for lid in lids:
            try:
                self.revoke_lease_verified_401(lid, revocation_client=revocation_client)
                revoked.append(lid)
            except Exception as exc:  # noqa: BLE001
                if first_err is None:
                    first_err = exc
                    first_failed_lid = lid
                failed_details.append(f"{lid}: {exc}")
        if first_err is not None:
            if len(failed_details) == 1:
                raise first_err
            lid = first_failed_lid or "<multiple>"
            msg = "Failed revoking one or more leases: " + "; ".join(failed_details)
            if isinstance(first_err, LeaseRevocationError):
                raise LeaseRevocationError(lid, msg) from first_err
            raise LeaseRecoveryError(lid, msg) from first_err
        return revoked
