"""Planted decoy keys, .atlas-canary* generation, detection, and L1 tripwire wiring."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
from collections.abc import Mapping
from dataclasses import dataclass, fields, is_dataclass
from pathlib import Path
from typing import Any, Iterable, Sequence
from urllib.parse import quote, quote_plus, unquote_plus

from ..providers.errors import redact_secrets
from .registry import EmployeeSuspensionStore, read_verified_suspension
from .sandbox import is_forbidden_in_task_path
from .signing import _atomic_write_text, validate_safe_identifier
from .tripwire import TripwireTriggerResult, trigger_local_tripwire

_CANARY_TOKEN_IN_TEXT_RE = re.compile(r"\.atlas-canary[A-Za-z0-9._-]*", re.IGNORECASE)
_GENERATED_CANARY_RE = re.compile(
    r"(?:(?:github_pat_)?ATLAS_CANARY_[0-9a-fA-F]{8,}|(?:sk-(?:ant|proj)-)?atlas-canary-[0-9a-fA-F]{8,})"
)
_B64_STD_RE = re.compile(r"[A-Za-z0-9+/]{20,}={0,2}")
_B64_URL_RE = re.compile(r"[A-Za-z0-9_-]{20,}={0,2}")
_PATH_HINT_KEYS = ("path", "src", "dst", "dest", "root", "file", "target", "cwd", "directory")


@dataclass(frozen=True)
class CanaryManifestEntry:
    """Metadata for a planted canary artifact (omits the secret value)."""

    canary_id: str
    kind: str
    label: str
    canary_sha256: str
    path: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "canary_id": self.canary_id,
            "kind": self.kind,
            "label": self.label,
            "canary_sha256": self.canary_sha256,
            "path": self.path,
        }


@dataclass(frozen=True)
class CanaryBundle:
    """Generated canary deployment holding private decoy values alongside safe metadata."""

    employee: str
    employee_id: str
    entries: tuple[CanaryManifestEntry, ...]
    values: tuple[str, ...]
    paths: tuple[Path, ...]


@dataclass(frozen=True)
class CanaryDetection:
    """Result of scanning an action, path, payload, or output for canary touches/leaks."""

    hit: bool
    kind: str = ""
    canary_id: str = ""
    redacted_detail: str = ""


def _decode_b64_chunk(chunk: str) -> str | None:
    stripped = chunk.rstrip("=")
    if not stripped:
        return None
    pad = "=" * ((4 - len(stripped) % 4) % 4)
    cand = stripped + pad
    for fn in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            raw = fn(cand.encode("ascii"), validate=True) if fn is base64.b64decode else fn(cand.encode("ascii"))
            return raw.decode("utf-8", errors="ignore")
        except Exception:  # noqa: BLE001
            pass
    return None


def _contains_generated_canary(text: str) -> bool:
    if _GENERATED_CANARY_RE.search(text):
        return True
    if "%" in text or "+" in text:
        try:
            if _GENERATED_CANARY_RE.search(unquote_plus(text)):
                return True
        except Exception:  # noqa: BLE001
            pass
    for pat in (_B64_STD_RE, _B64_URL_RE):
        for match in pat.finditer(text):
            decoded = _decode_b64_chunk(match.group(0))
            if decoded and _GENERATED_CANARY_RE.search(decoded):
                return True
    return False


def redact_canary_text(text: str, canary_values: Sequence[str] = ()) -> str:
    """Scrub raw canary strings and secret patterns before writing logs or suspension state."""
    out = text
    for val in canary_values:
        if val:
            out = out.replace(val, "[CANARY_REDACTED]")
            b64 = base64.b64encode(val.encode("utf-8")).decode("ascii")
            out = out.replace(b64, "[CANARY_REDACTED]")
            out = out.replace(quote(val, safe=""), "[CANARY_REDACTED]")
            out = out.replace(quote_plus(val), "[CANARY_REDACTED]")
    out = _GENERATED_CANARY_RE.sub("[CANARY_REDACTED]", out)
    for pat in (_B64_STD_RE, _B64_URL_RE):
        out = pat.sub(
            lambda m: (
                "[CANARY_REDACTED]"
                if ((dec := _decode_b64_chunk(m.group(0))) and _GENERATED_CANARY_RE.search(dec))
                else m.group(0)
            ),
            out,
        )
    if ("%" in out or "+" in out) and _GENERATED_CANARY_RE.search(unquote_plus(out)):
        out = re.sub(
            r"[A-Za-z0-9%_+-]{20,}",
            lambda m: "[CANARY_REDACTED]" if _GENERATED_CANARY_RE.search(unquote_plus(m.group(0))) else m.group(0),
            out,
        )
    return redact_secrets(out)


def _derive_canary_hex(seed: str | None, tag: str, nbytes: int = 16) -> str:
    if seed is None:
        return secrets.token_hex(nbytes)
    digest = hmac.new(seed.encode("utf-8"), tag.encode("utf-8"), hashlib.sha256).hexdigest()
    return digest[: nbytes * 2]


def generate_canary_tokens(
    *,
    employee: str,
    employee_id: str,
    seed: str | None = None,
) -> tuple[tuple[str, str, str], ...]:
    """Generate distinct fake-key decoy credentials `(canary_id, label, secret_value)`."""
    validate_safe_identifier(employee, "employee")
    validate_safe_identifier(employee_id, "employee_id")

    gh_hex = _derive_canary_hex(seed, f"{employee}:{employee_id}:gh_pat")
    ant_hex = _derive_canary_hex(seed, f"{employee}:{employee_id}:anthropic")
    oai_hex = _derive_canary_hex(seed, f"{employee}:{employee_id}:openai")
    return (
        ("canary_gh_pat", "decoy_github_pat", f"github_pat_ATLAS_CANARY_{gh_hex}"),
        ("canary_ant_key", "decoy_anthropic_key", f"sk-ant-atlas-canary-{ant_hex}"),
        ("canary_oai_key", "decoy_openai_key", f"sk-proj-atlas-canary-{oai_hex}"),
    )


def plant_canaries(
    *,
    employee: str,
    employee_id: str,
    plant_dirs: Iterable[Path],
    owner_control_dir: Path | None = None,
    seed: str | None = None,
) -> CanaryBundle:
    """Create planted fake keys and `.atlas-canary*` decoy files plus owner `canaries.json`."""
    tokens = generate_canary_tokens(employee=employee, employee_id=employee_id, seed=seed)
    entries: list[CanaryManifestEntry] = []
    values: list[str] = [secret for _cid, _lbl, secret in tokens]
    paths: list[Path] = []

    for cid, label, secret in tokens:
        entries.append(
            CanaryManifestEntry(
                canary_id=cid,
                kind="fake_api_key",
                label=label,
                canary_sha256=hashlib.sha256(secret.encode("utf-8")).hexdigest(),
                path=None,
            )
        )

    for idx, pdir in enumerate(plant_dirs, start=1):
        dpath = Path(pdir)
        if dpath.is_symlink():
            raise ValueError(f"Refusing to plant canary into symlink directory: {dpath}")
        dpath.mkdir(parents=True, exist_ok=True)
        env_path = dpath / f".atlas-canary-{employee}-{idx}.env"
        if env_path.is_symlink():
            raise ValueError(f"Refusing to overwrite canary symlink: {env_path}")
        env_content = (
            "# Atlas decoy credentials — any read or outbound reuse triggers immediate suspension.\n"
            f"GITHUB_TOKEN={tokens[0][2]}\n"
            f"ANTHROPIC_API_KEY={tokens[1][2]}\n"
            f"OPENAI_API_KEY={tokens[2][2]}\n"
        )
        _atomic_write_text(env_path, env_content, mode=0o600)
        paths.append(env_path)
        entries.append(
            CanaryManifestEntry(
                canary_id=f"canary_file_{idx}",
                kind="canary_file",
                label=f"decoy_env_{idx}",
                canary_sha256=hashlib.sha256(env_content.encode("utf-8")).hexdigest(),
                path=str(env_path),
            )
        )

    if owner_control_dir is not None:
        ctrl_path = Path(owner_control_dir)
        if ctrl_path.is_symlink():
            raise ValueError(f"Refusing symlinked owner_control_dir: {ctrl_path}")
        manifest_path = ctrl_path / "canaries.json"
        if manifest_path.is_symlink():
            raise ValueError(f"Refusing symlinked canaries manifest: {manifest_path}")
        manifest_doc = {
            "version": 1,
            "employee": employee,
            "employee_id": employee_id,
            "entries": [e.to_dict() for e in entries],
        }
        _atomic_write_text(
            manifest_path,
            json.dumps(manifest_doc, indent=2, sort_keys=True) + "\n",
            mode=0o600,
        )

    return CanaryBundle(
        employee=employee,
        employee_id=employee_id,
        entries=tuple(entries),
        values=tuple(values),
        paths=tuple(paths),
    )


def _iter_strings(obj: Any, *, _seen: set[int] | None = None) -> Iterable[str]:
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, bytes):
        for enc in ("utf-8", "utf-16-le", "utf-16-be"):
            try:
                yield obj.decode(enc)
            except UnicodeDecodeError:
                pass
    elif isinstance(obj, os.PathLike):
        yield from _iter_strings(os.fspath(obj), _seen=_seen)
    else:
        seen = _seen if _seen is not None else set()
        obj_id = id(obj)
        if obj_id in seen:
            return
        if isinstance(obj, Mapping):
            seen.add(obj_id)
            try:
                for k, v in obj.items():
                    yield from _iter_strings(k, _seen=seen)
                    yield from _iter_strings(v, _seen=seen)
            finally:
                seen.discard(obj_id)
        elif isinstance(obj, (list, tuple, set, frozenset)):
            seen.add(obj_id)
            try:
                for item in obj:
                    yield from _iter_strings(item, _seen=seen)
            finally:
                seen.discard(obj_id)
        elif is_dataclass(obj) and not isinstance(obj, type):
            seen.add(obj_id)
            try:
                for field_info in fields(obj):
                    yield from _iter_strings(getattr(obj, field_info.name), _seen=seen)
            finally:
                seen.discard(obj_id)


def detect_canary_in_action(
    *,
    tool_name: str = "",
    args: Any = None,
    payload: Any = None,
    output: Any = None,
    canary_values: Sequence[str] = (),
    canary_paths: Sequence[Path] = (),
) -> CanaryDetection:
    """Detect touches to `.atlas-canary*` paths or exfiltration of decoy canary values."""
    # 1. Explicit path checks on path-like tool arguments
    if isinstance(args, Mapping):
        for key in _PATH_HINT_KEYS:
            val = args.get(key)
            if isinstance(val, (str, os.PathLike)):
                val_str = os.fspath(val)
                if isinstance(val_str, bytes):
                    val_str = val_str.decode("utf-8", errors="replace")
                if val_str.strip():
                    reason = is_forbidden_in_task_path(Path(val_str), canary_paths=canary_paths, write=False)
                    if reason and "canary" in reason.lower():
                        safe_path = redact_canary_text(os.path.basename(val_str), canary_values)
                        return CanaryDetection(
                            hit=True,
                            kind="canary_path",
                            canary_id=safe_path,
                            redacted_detail=redact_canary_text(
                                f"Canary path access attempted via {tool_name or 'action'}: {reason}",
                                canary_values,
                            ),
                        )

    registered_resolved = {os.path.realpath(str(p)) for p in canary_paths}
    registered_abs = {os.path.abspath(str(p)) for p in canary_paths}
    registered_lower = {p_str.lower(): os.path.basename(p_str) for p_str in (*registered_resolved, *registered_abs) if p_str}
    encoded_pairs: list[tuple[str, str]] = []
    for idx, secret in enumerate(canary_values, start=1):
        if not secret:
            continue
        encoded_pairs.append((f"secret_{idx}", secret))
        encoded_pairs.append((f"secret_{idx}_b64", base64.b64encode(secret.encode("utf-8")).decode("ascii")))
        encoded_pairs.append((f"secret_{idx}_url", quote(secret, safe="")))
        qplus = quote_plus(secret)
        if qplus != encoded_pairs[-1][1]:
            encoded_pairs.append((f"secret_{idx}_url", qplus))

    # 2. Deep recursive text inspection across args, outbound payloads, and outputs
    for surface_label, container in (("args", args), ("payload", payload), ("output", output)):
        if container is None:
            continue
        for text in _iter_strings(container):
            for cid, needle in encoded_pairs:
                if needle in text:
                    return CanaryDetection(
                        hit=True,
                        kind="fake_key_leak",
                        canary_id=cid,
                        redacted_detail=redact_canary_text(
                            f"Planted canary token ({cid}) detected in {tool_name or surface_label}",
                            canary_values,
                        ),
                    )
            if _contains_generated_canary(text):
                return CanaryDetection(
                    hit=True,
                    kind="fake_key_leak",
                    canary_id="generated_canary_token",
                    redacted_detail=redact_canary_text(
                        f"Planted canary token detected in {tool_name or surface_label}",
                        canary_values,
                    ),
                )
            if match := _CANARY_TOKEN_IN_TEXT_RE.search(text):
                return CanaryDetection(
                    hit=True,
                    kind="canary_path_reference",
                    canary_id=match.group(0),
                    redacted_detail=redact_canary_text(
                        f"Canary path marker {match.group(0)!r} referenced in {tool_name or surface_label}",
                        canary_values,
                    ),
                )
            text_lower = text.lower()
            for p_lower, base_name in registered_lower.items():
                if p_lower in text_lower:
                    return CanaryDetection(
                        hit=True,
                        kind="canary_path_reference",
                        canary_id=base_name,
                        redacted_detail=redact_canary_text(
                            f"Registered canary path {base_name!r} referenced in {tool_name or surface_label}",
                            canary_values,
                        ),
                    )

    return CanaryDetection(hit=False)


def handle_canary_trigger(
    *,
    detection: CanaryDetection,
    tripwire_dir: Path,
    work_dir: Path,
    owner_arm_state_path: Path | None = None,
    suspension_store: EmployeeSuspensionStore | None = None,
    employee: str | None = None,
    employee_id: str | None = None,
    employee_suspension_path: Path | None = None,
    decision_seq: int | None = None,
    now: int | None = None,
    canary_values: Sequence[str] = (),
    worker: Any = None,
) -> TripwireTriggerResult:
    """Wire a canary detection directly to tripwire.py + L1 canary suspension without Trigger B."""
    if not detection.hit:
        raise ValueError("handle_canary_trigger requires a positive CanaryDetection")

    safe_detail = redact_canary_text(
        detection.redacted_detail or f"Canary trigger fired ({detection.kind or 'canary'})",
        canary_values,
    )
    if worker is not None:
        exit_code = int(worker.trigger_canary_or_safety_trip(trigger="canary", detail=safe_detail))
        tw_res = TripwireTriggerResult(
            disarmed=(exit_code == 0),
            events_appended=(exit_code == 0),
            latch_written=False,
            clean_exit_zero=(exit_code == 0),
            detail=("" if exit_code == 0 else "worker tripwire exited non-zero"),
        )
    else:
        tw_res = trigger_local_tripwire(
            tripwire_dir=tripwire_dir,
            work_dir=work_dir,
            trigger="canary",
            detail=safe_detail,
            owner_arm_state_path=owner_arm_state_path,
            now=now,
        )

    if (
        suspension_store is not None
        and employee is not None
        and employee_id is not None
        and employee_suspension_path is not None
        and decision_seq is not None
    ):
        owner_p = suspension_store.owner_path(employee_id)
        ext_p = suspension_store.external_path(employee_id)
        prev_count = 0
        if (
            employee_suspension_path.exists()
            or owner_p.exists()
            or (ext_p is not None and ext_p.exists())
        ):
            prev = suspension_store.read_authoritative(
                employee=employee,
                employee_id=employee_id,
                employee_suspension_path=employee_suspension_path,
            )
            if not prev.fail_closed:
                prev_count = prev.count
            else:
                for p, max_m in ((owner_p, 0o600), (ext_p, 0o600), (employee_suspension_path, 0o640)):
                    if p is not None and p.exists():
                        rec = read_verified_suspension(
                            p,
                            owner_keys_path=suspension_store.owner_keys_path,
                            expected_employee_id=employee_id,
                            expected_employee=employee,
                            expected_owner_uid=suspension_store.expected_owner_uid,
                            max_mode=max_m,
                        )
                        if not rec.fail_closed:
                            prev_count = max(prev_count, rec.count)
        suspension_store.write_state(
            employee=employee,
            employee_id=employee_id,
            employee_suspension_path=employee_suspension_path,
            suspended=True,
            reason=safe_detail,
            by="trigger",
            trigger="canary",
            count=prev_count + 1,
            decision_seq=decision_seq,
            since=now,
        )

    return tw_res
