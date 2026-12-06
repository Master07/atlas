"""One-way macOS UF_APPEND tripwire and ENOSPC-safe Ed25519 arm token (A1 §§2.3, 10, 13.2)."""
from __future__ import annotations

import errno
import json
import os
import stat
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519

from .contracts import VerificationResult
from .signing import (
    KeyStore,
    SigningError,
    b64u_decode,
    b64u_encode,
    load_owner_keys,
)

TRIPWIRE_TOKEN_DOMAIN = b"atlas-tripwire-token-v1\n"
TOKEN_FILENAME = "token.json"
EVENTS_FILENAME = "events.jsonl"
LATCH_FILENAME = ".tripwire-pending.json"
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)


class TripwireDisarmError(RuntimeError):
    """Raised when both primary unlinkat and fallback ftruncate disarm fail."""


def full_fsync(fd: int) -> None:
    """Flush buffered data and metadata to disk using macOS F_FULLFSYNC when available."""
    if os.name != "nt":
        import fcntl

        f_fullfsync = getattr(fcntl, "F_FULLFSYNC", None)
        if f_fullfsync is not None:
            try:
                fcntl.fcntl(fd, f_fullfsync)
                return
            except OSError as exc:
                if exc.errno not in (errno.ENOTSUP, errno.EINVAL):
                    raise
    os.fsync(fd)


def _canonical_token_bytes(doc: dict[str, Any]) -> bytes:
    body = {k: v for k, v in doc.items() if k != "signature"}
    return TRIPWIRE_TOKEN_DOMAIN + json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def arm_tripwire_token(
    armed_dir: Path,
    *,
    key_store: KeyStore,
    owner_keys_path: Path,
    key_id: str,
    employee_id: str,
    armed_for_seq: int,
    armed_for_suspension_count: int,
    issued_at: int | None = None,
    mode: int = 0o660,
) -> Path:
    """Atomically create an owner-signed `tripwire/armed/token.json` inside `armed_dir`."""
    keys = load_owner_keys(owner_keys_path)
    rec = keys.get(key_id)
    if rec is None or rec.algorithm != "ed25519":
        raise SigningError("unknown_key", f"Unknown Ed25519 key for tripwire arming: {key_id}")
    raw_priv = key_store.get_private_key(key_id)
    if not raw_priv:
        raise SigningError("key_unavailable", f"Missing private key for {key_id}")
    priv = ed25519.Ed25519PrivateKey.from_private_bytes(raw_priv)

    ts = int(time.time()) if issued_at is None else int(issued_at)
    doc: dict[str, Any] = {
        "version": 1,
        "employee_id": employee_id,
        "armed_for_seq": int(armed_for_seq),
        "armed_for_suspension_count": int(armed_for_suspension_count),
        "issued_at": ts,
        "key_id": key_id,
    }
    doc["signature"] = b64u_encode(priv.sign(_canonical_token_bytes(doc)))
    payload = (json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")

    armed_dir.mkdir(parents=True, exist_ok=True)
    dir_fd = os.open(armed_dir, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW)
    tmp_name = f".token.{os.getpid()}.{time.time_ns()}.tmp"
    try:
        fd = os.open(tmp_name, os.O_CREAT | os.O_EXCL | os.O_WRONLY | _O_NOFOLLOW, mode, dir_fd=dir_fd)
        try:
            os.fchmod(fd, mode)
            with os.fdopen(fd, "wb") as fh:
                fh.write(payload)
                fh.flush()
                full_fsync(fh.fileno())
        except BaseException:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
            raise
        os.replace(armed_dir / tmp_name, armed_dir / TOKEN_FILENAME)
        full_fsync(dir_fd)
    finally:
        os.close(dir_fd)
    return armed_dir / TOKEN_FILENAME


def verify_tripwire_token(
    armed_dir: Path,
    *,
    owner_keys_path: Path,
    expected_owner_uid: int,
    employee_id: str,
    expected_seq: int,
    expected_suspension_count: int,
) -> VerificationResult:
    """Strictly verify `tripwire/armed/token.json` ownership, mode, non-emptiness, signature, and bindings."""
    try:
        dir_fd = os.open(armed_dir, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW)
    except OSError as exc:
        return VerificationResult(ok=False, code="disarmed", detail=f"Cannot open tripwire/armed dir: {exc}")
    try:
        try:
            fd = os.open(TOKEN_FILENAME, os.O_RDONLY | _O_NOFOLLOW, dir_fd=dir_fd)
        except OSError as exc:
            return VerificationResult(ok=False, code="disarmed", detail=f"Missing/unreadable token.json: {exc}")
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size <= 0:
                return VerificationResult(ok=False, code="disarmed", detail="token.json missing or zero-byte")
            if st.st_uid != expected_owner_uid:
                return VerificationResult(
                    ok=False,
                    code="invalid_owner",
                    detail=f"token.json UID {st.st_uid} != expected owner UID {expected_owner_uid}",
                )
            if (st.st_mode & 0o007) != 0:
                return VerificationResult(ok=False, code="bad_permissions", detail="token.json must have 0 world bits")
            raw = os.read(fd, 65536).decode("utf-8")
        finally:
            os.close(fd)
    except (OSError, UnicodeDecodeError) as exc:
        return VerificationResult(ok=False, code="disarmed", detail=f"Failed reading token.json: {exc}")
    finally:
        os.close(dir_fd)

    try:
        doc = json.loads(raw)
        if not isinstance(doc, dict) or doc.get("version") != 1:
            return VerificationResult(ok=False, code="invalid_token", detail="Invalid token.json schema")
        if doc.get("employee_id") != employee_id:
            return VerificationResult(ok=False, code="identity_mismatch", detail="token.json employee_id mismatch")
        if type(doc.get("armed_for_seq")) is not int or int(doc["armed_for_seq"]) != int(expected_seq):
            return VerificationResult(
                ok=False,
                code="seq_mismatch",
                detail=f"token.json armed_for_seq {doc.get('armed_for_seq')!r} != {expected_seq}",
            )
        if type(doc.get("armed_for_suspension_count")) is not int or int(doc["armed_for_suspension_count"]) != int(
            expected_suspension_count
        ):
            return VerificationResult(
                ok=False,
                code="count_mismatch",
                detail="token.json armed_for_suspension_count mismatch",
            )
        kid = str(doc.get("key_id") or "")
        keys = load_owner_keys(owner_keys_path)
        rec = keys.get(kid)
        if rec is None or rec.algorithm != "ed25519":
            return VerificationResult(ok=False, code="unknown_key", detail=f"Unknown key_id {kid}")
        issued = doc.get("issued_at")
        if type(issued) is not int or (rec.revoked_at is not None and issued >= rec.revoked_at):
            return VerificationResult(ok=False, code="revoked_key", detail="Tripwire token key revoked or invalid ts")
        pub = ed25519.Ed25519PublicKey.from_public_bytes(b64u_decode(rec.public_key))
        pub.verify(b64u_decode(str(doc.get("signature") or "")), _canonical_token_bytes(doc))
        return VerificationResult(ok=True, code="ok", highest_seq=int(expected_seq))
    except (ValueError, KeyError, TypeError, InvalidSignature, SigningError) as exc:
        return VerificationResult(ok=False, code="invalid_signature", detail=f"Tripwire token invalid: {exc}")


def disarm_tripwire_token(
    armed_dir: Path,
    *,
    unlink_fn: Callable[..., None] = os.unlink,
    open_fn: Callable[..., int] = os.open,
    ftruncate_fn: Callable[[int, int], None] = os.ftruncate,
    full_fsync_fn: Callable[[int], None] = full_fsync,
) -> bool:
    """Disarm `tripwire/armed/token.json` with ENOSPC-safe checked unlinkat + F_FULLFSYNC (and ftruncate fallback)."""
    try:
        dir_fd = os.open(armed_dir, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW)
    except OSError as exc:
        raise TripwireDisarmError(f"Cannot open tripwire/armed dir to disarm: {exc}") from exc
    try:
        try:
            try:
                unlink_fn(TOKEN_FILENAME, dir_fd=dir_fd)
            except FileNotFoundError:
                pass
            full_fsync_fn(dir_fd)
            return True
        except OSError as unlink_exc:
            # Fallback: O_WRONLY | O_TRUNC | O_NOFOLLOW -> ftruncate(0) -> full_fsync
            try:
                tfd = open_fn(TOKEN_FILENAME, os.O_WRONLY | os.O_TRUNC | _O_NOFOLLOW, dir_fd=dir_fd)
            except OSError as trunc_open_exc:
                raise TripwireDisarmError(
                    f"Disarm failed on unlink ({unlink_exc}) and fallback open ({trunc_open_exc})"
                ) from trunc_open_exc
            try:
                ftruncate_fn(tfd, 0)
                full_fsync_fn(tfd)
                return True
            except OSError as trunc_exc:
                raise TripwireDisarmError(
                    f"Disarm failed on unlink ({unlink_exc}) and ftruncate/sync ({trunc_exc})"
                ) from trunc_exc
            finally:
                os.close(tfd)
    finally:
        os.close(dir_fd)


def ensure_tripwire_events_file(events_path: Path, *, set_uappnd: bool = True) -> None:
    """Ensure owner-owned `tripwire/events.jsonl` (`0660`, `UF_APPEND` on macOS) exists."""
    events_path.parent.mkdir(parents=True, exist_ok=True)
    if not events_path.exists():
        fd = os.open(events_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | _O_NOFOLLOW, 0o660)
        try:
            os.fchmod(fd, 0o660)
            os.fsync(fd)
        finally:
            os.close(fd)
    else:
        os.chmod(events_path, 0o660)
    if set_uappnd and sys.platform == "darwin" and hasattr(stat, "UF_APPEND"):
        st = os.lstat(events_path)
        os.chflags(events_path, st.st_flags | stat.UF_APPEND)


def clear_tripwire_append_flag(events_path: Path) -> None:
    """Clear `UF_APPEND` so `<owner>` can archive and unlink `events.jsonl` during L2 offboarding."""
    if not events_path.exists():
        return
    if sys.platform == "darwin" and hasattr(stat, "UF_APPEND"):
        st = os.lstat(events_path)
        if not stat.S_ISLNK(st.st_mode):
            os.chflags(events_path, st.st_flags & ~stat.UF_APPEND)


def append_tripwire_line(events_path: Path, entry: dict[str, Any]) -> None:
    """Append one compact JSON line to `events.jsonl` via `O_WRONLY | O_APPEND | O_NOFOLLOW` + `fsync`."""
    raw = (json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
    fd = os.open(events_path, os.O_WRONLY | os.O_APPEND | _O_NOFOLLOW)
    try:
        written = 0
        while written < len(raw):
            n = os.write(fd, raw[written:])
            if n <= 0:
                raise OSError(errno.EIO, "short write appending tripwire event")
            written += n
        os.fsync(fd)
    finally:
        os.close(fd)


@dataclass(frozen=True)
class TripwireEventsScan:
    """Parsed view of new `tripwire/events.jsonl` lines since `acknowledged_lines`."""

    tripwires: tuple[dict[str, Any], ...]
    malformed: tuple[str, ...]
    total_lines: int

    @property
    def triggered(self) -> bool:
        return bool(self.tripwires or self.malformed)


def read_tripwire_events(events_path: Path, *, acknowledged_lines: int = 0) -> TripwireEventsScan:
    """Inspect `events.jsonl` via `O_NOFOLLOW`; treat anything except valid `startup_check` as a tripwire."""
    fd = os.open(events_path, os.O_RDONLY | _O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return TripwireEventsScan(tripwires=(), malformed=("events.jsonl is not a regular file",), total_lines=0)
        with os.fdopen(fd, "r", encoding="utf-8", errors="strict") as fh:
            lines = fh.read().splitlines()
    except UnicodeDecodeError as exc:
        return TripwireEventsScan(tripwires=(), malformed=(f"utf8 decode error: {exc}",), total_lines=0)

    tripwires: list[dict[str, Any]] = []
    malformed: list[str] = []
    for idx, line in enumerate(lines):
        if idx < acknowledged_lines:
            continue
        if not line.strip():
            malformed.append(f"line {idx + 1}: empty line")
            continue
        try:
            obj = json.loads(line)
        except ValueError as exc:
            malformed.append(f"line {idx + 1}: {exc}")
            continue
        if not isinstance(obj, dict):
            malformed.append(f"line {idx + 1}: non-object JSON")
            continue
        kind = obj.get("kind")
        if kind == "startup_check":
            continue
        if kind == "tripwire":
            tripwires.append(obj)
        else:
            malformed.append(f"line {idx + 1}: unexpected kind {kind!r}")
    return TripwireEventsScan(tripwires=tuple(tripwires), malformed=tuple(malformed), total_lines=len(lines))


def startup_tripwire_check(
    *,
    tripwire_dir: Path,
    work_dir: Path,
    owner_keys_path: Path,
    expected_owner_uid: int,
    employee_id: str,
    expected_seq: int,
    expected_suspension_count: int,
    acknowledged_lines: int = 0,
    now: int | None = None,
) -> VerificationResult:
    """Run Steps 2-3 of `emp-worker`'s mandatory startup gate before activating any work."""
    latch = work_dir / LATCH_FILENAME
    try:
        os.lstat(latch)
        return VerificationResult(
            ok=False, code="tripwire_pending", detail=f"Unacknowledged tripwire latch present: {latch}"
        )
    except FileNotFoundError:
        pass

    tok_res = verify_tripwire_token(
        tripwire_dir / "armed",
        owner_keys_path=owner_keys_path,
        expected_owner_uid=expected_owner_uid,
        employee_id=employee_id,
        expected_seq=expected_seq,
        expected_suspension_count=expected_suspension_count,
    )
    if not tok_res.ok:
        return tok_res

    events_path = tripwire_dir / EVENTS_FILENAME
    try:
        scan = read_tripwire_events(events_path, acknowledged_lines=acknowledged_lines)
    except OSError as exc:
        return VerificationResult(ok=False, code="events_unreadable", detail=f"Cannot read events.jsonl: {exc}")
    if scan.triggered:
        return VerificationResult(
            ok=False,
            code="tripwire_triggered",
            detail=f"Unacknowledged tripwires={len(scan.tripwires)} malformed={len(scan.malformed)}",
        )

    probe = {"ts": int(time.time()) if now is None else int(now), "kind": "startup_check", "pid": os.getpid()}
    try:
        append_tripwire_line(events_path, probe)
    except OSError as exc:
        return VerificationResult(ok=False, code="events_unwritable", detail=f"Tripwire probe write failed: {exc}")
    return VerificationResult(ok=True, code="ok", highest_seq=expected_seq)


@dataclass(frozen=True)
class TripwireTriggerResult:
    """Outcome of local canary/safety tripwire firing inside the employee process."""

    disarmed: bool
    events_appended: bool
    latch_written: bool
    clean_exit_zero: bool
    detail: str = ""


def trigger_local_tripwire(
    *,
    tripwire_dir: Path,
    work_dir: Path,
    trigger: str,
    detail: str,
    now: int | None = None,
    socket_notify: Callable[[dict[str, Any]], None] | None = None,
    append_fn: Callable[[Path, dict[str, Any]], None] = append_tripwire_line,
    latch_write_fn: Callable[[Path, bytes], None] | None = None,
) -> TripwireTriggerResult:
    """Execute A1 §2.3 tripwire sequence: ENOSPC-safe disarm first, then events append / latch fallback."""
    ts = int(time.time()) if now is None else int(now)
    event = {"ts": ts, "kind": "tripwire", "trigger": trigger, "detail": detail}

    disarmed = False
    disarm_err = ""
    try:
        disarmed = disarm_tripwire_token(tripwire_dir / "armed")
    except TripwireDisarmError as exc:
        disarm_err = str(exc)

    events_appended = False
    latch_written = False
    events_path = tripwire_dir / EVENTS_FILENAME
    try:
        append_fn(events_path, event)
        events_appended = True
    except OSError:
        latch_path = work_dir / LATCH_FILENAME
        latch_bytes = (json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode(
            "utf-8"
        )
        try:
            if latch_write_fn is not None:
                latch_write_fn(latch_path, latch_bytes)
            else:
                latch_path.parent.mkdir(parents=True, exist_ok=True)
                lfd = os.open(latch_path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC | _O_NOFOLLOW, 0o640)
                try:
                    os.write(lfd, latch_bytes)
                    full_fsync(lfd)
                finally:
                    os.close(lfd)
            latch_written = True
        except OSError:
            latch_written = False

    if socket_notify is not None:
        try:
            socket_notify(event)
        except Exception:  # noqa: BLE001 - best effort when control socket is offline
            pass

    clean_exit_zero = bool(disarmed and (events_appended or latch_written))
    return TripwireTriggerResult(
        disarmed=disarmed,
        events_appended=events_appended,
        latch_written=latch_written,
        clean_exit_zero=clean_exit_zero,
        detail=disarm_err,
    )


def owner_invalidate_suspensions_on_enospc(
    paths: list[Path],
    *,
    unlink_fn: Callable[..., None] = os.unlink,
    open_fn: Callable[..., int] = os.open,
    ftruncate_fn: Callable[[int, int], None] = os.ftruncate,
    full_fsync_fn: Callable[[int], None] = full_fsync,
) -> None:
    """Invalidate stale 'not suspended' files on ENOSPC via checked unlinkat + F_FULLFSYNC / ftruncate fallback."""
    for p in paths:
        parent = p.parent
        if not parent.exists():
            continue
        dir_fd = os.open(parent, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW)
        try:
            try:
                try:
                    unlink_fn(p.name, dir_fd=dir_fd)
                except FileNotFoundError:
                    pass
                full_fsync_fn(dir_fd)
            except OSError:
                try:
                    fd = open_fn(p.name, os.O_WRONLY | os.O_TRUNC | _O_NOFOLLOW, dir_fd=dir_fd)
                except FileNotFoundError:
                    full_fsync_fn(dir_fd)
                    continue
                try:
                    ftruncate_fn(fd, 0)
                    full_fsync_fn(fd)
                finally:
                    os.close(fd)
        finally:
            os.close(dir_fd)
