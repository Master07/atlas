"""Token usage per model call: counts only, never content.

Each call the provider reports usage for becomes one JSON line in
``<state_dir>/usage/<YYYY-MM>.jsonl``: time, source (chat, memory, triage), the
session id when there is one, the model, whether it runs locally, and the input,
cached-input and output token counts. Monthly files are never rotated away, so
history survives; they stay small (about 150 bytes a call).

Estimated cost uses ``settings.usage.prices`` (US dollars per million tokens)
over the built-in defaults. Local models cost nothing. A model with no price
has no cost, and the totals say the estimate is incomplete.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import os
import tempfile
import threading
import time
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from ._filelock import exclusive_lock
from .config import ModelPrice, Settings, _default_prices

_lock = threading.Lock()
_active_lock = threading.Lock()
_active_calls: dict[str, dict[str, Decimal]] = {}
_LOCAL_HOSTS = {"localhost"}
_MILLION = Decimal("1000000")


def _active_key(settings: Settings) -> str:
    return str(_folder(settings).resolve())


def register_active_call(settings: Settings, call_id: str, estimated_max_cost_usd: Decimal) -> None:
    """Register an in-flight model call in this process so live spend reads do not misclassify it."""
    est = _to_decimal(estimated_max_cost_usd, "estimated_max_cost_usd")
    with _active_lock:
        _active_calls.setdefault(_active_key(settings), {})[call_id] = est


def unregister_active_call(settings: Settings, call_id: str) -> None:
    """Remove a finished in-flight model call from the active registry."""
    key = _active_key(settings)
    with _active_lock:
        bucket = _active_calls.get(key)
        if bucket is not None:
            bucket.pop(call_id, None)
            if not bucket:
                _active_calls.pop(key, None)


def active_call_cost(settings: Settings, call_id: str | None) -> Decimal | None:
    """Return reserved estimate if ``call_id`` is currently in flight in this process, else None."""
    if not call_id:
        return None
    with _active_lock:
        return _active_calls.get(_active_key(settings), {}).get(call_id)


class UsageIntegrityError(RuntimeError):
    """Raised when strict employee usage accounting fails closed."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail or code
        super().__init__(f"{code}: {self.detail}" if detail else code)


def usage_state_path(settings: Settings) -> Path:
    return _folder(settings) / "usage-state.json"


def _to_decimal(value: Any, name: str) -> Decimal:
    if isinstance(value, bool):
        raise UsageIntegrityError("usage_corrupt", f"invalid {name}")
    try:
        dec = Decimal(str(value))
    except (InvalidOperation, ValueError, TypeError) as exc:
        raise UsageIntegrityError("usage_corrupt", f"invalid {name}") from exc
    if not dec.is_finite() or dec < 0:
        raise UsageIntegrityError("usage_corrupt", f"negative or non-finite {name}")
    return dec


def decimal_cost(
    price: ModelPrice,
    n_in: int,
    n_cached: int,
    n_out: int,
    n_cache_write: int = 0,
) -> Decimal:
    """Exact Decimal cost in USD for token counts against a signed ModelPrice."""
    for name, val in (("input", n_in), ("cached", n_cached), ("output", n_out), ("cache_write", n_cache_write)):
        if type(val) is not int or val < 0:
            raise UsageIntegrityError("usage_corrupt", f"invalid token count for {name}")
    in_rate = _to_decimal(price.input, "price.input")
    cached_rate = _to_decimal(price.cached_input, "price.cached_input")
    out_rate = _to_decimal(price.output, "price.output")
    cw_rate = (
        _to_decimal(price.cache_write, "price.cache_write")
        if price.cache_write is not None
        else (Decimal("1.25") * in_rate)
    )
    total = (
        Decimal(n_in) * in_rate
        + Decimal(n_cached) * cached_rate
        + Decimal(n_out) * out_rate
        + Decimal(n_cache_write) * cw_rate
    ) / _MILLION
    return total


def _chain_step(prev_hex: str, raw_line: bytes) -> str:
    h = hashlib.sha256()
    h.update(prev_hex.encode("ascii"))
    h.update(b":")
    h.update(raw_line)
    return h.hexdigest()


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    try:
        fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    except OSError as exc:
        raise UsageIntegrityError("usage_write_failed", str(exc)) from exc
    try:
        payload = json.dumps(data, separators=(",", ":"), sort_keys=True)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException as exc:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        if isinstance(exc, UsageIntegrityError):
            raise
        raise UsageIntegrityError("usage_write_failed", str(exc)) from exc


def _read_text_nofollow(path: Path) -> str:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise UsageIntegrityError("usage_corrupt", str(exc)) from exc
    try:
        with os.fdopen(fd, "rb") as fh:
            raw = fh.read()
    except OSError as exc:
        raise UsageIntegrityError("usage_corrupt", str(exc)) from exc
    try:
        return raw.decode("utf-8")
    except UnicodeError as exc:
        raise UsageIntegrityError("usage_corrupt", f"invalid UTF-8 in {path.name}") from exc


def _empty_state() -> dict[str, Any]:
    return {
        "version": 1,
        "sealed": False,
        "months": {},
        "pending_call": None,
        "pending_calls": {},
        "reconciled_calls": [],
    }


def _read_state_checked(settings: Settings) -> dict[str, Any] | None:
    p = usage_state_path(settings)
    try:
        text = _read_text_nofollow(p)
    except FileNotFoundError:
        return None
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise UsageIntegrityError("usage_corrupt", f"malformed usage-state.json: {exc}") from exc
    if not isinstance(data, dict) or data.get("version") != 1:
        raise UsageIntegrityError("usage_corrupt", "invalid usage-state.json schema")
    months = data.get("months")
    if months is None:
        months = {}
    elif not isinstance(months, dict):
        raise UsageIntegrityError("usage_corrupt", "invalid usage-state.json months field")
    for m_key, m_val in months.items():
        if not isinstance(m_key, str) or not m_key or not isinstance(m_val, dict):
            raise UsageIntegrityError("usage_corrupt", f"invalid usage-state.json month entry: {m_key!r}")
        m_lines = m_val.get("lines", 0)
        if type(m_lines) is not int or m_lines < 0:
            raise UsageIntegrityError("usage_corrupt", f"invalid month lines for {m_key!r}")
        if not isinstance(m_val.get("chain_sha256", ""), str):
            raise UsageIntegrityError("usage_corrupt", f"invalid month chain hash for {m_key!r}")
    raw_pending_calls = data.get("pending_calls")
    if raw_pending_calls is not None and not isinstance(raw_pending_calls, dict):
        raise UsageIntegrityError("usage_corrupt", "invalid usage-state.json pending_calls field")
    pending_calls = dict(raw_pending_calls or {})
    legacy_pending = data.get("pending_call")
    if legacy_pending is not None and not isinstance(legacy_pending, dict):
        raise UsageIntegrityError("usage_corrupt", "invalid usage-state.json pending_call field")
    if isinstance(legacy_pending, dict) and legacy_pending.get("call_id"):
        pending_calls.setdefault(str(legacy_pending["call_id"]), legacy_pending)
    for p_key, p_val in pending_calls.items():
        if not isinstance(p_key, str) or not p_key or not isinstance(p_val, dict):
            raise UsageIntegrityError("usage_corrupt", f"invalid usage-state.json pending_calls entry: {p_key!r}")
        if "ym" in p_val and p_val["ym"] is not None and not isinstance(p_val["ym"], str):
            raise UsageIntegrityError("usage_corrupt", f"invalid pending call ym for {p_key!r}")
        _to_decimal(p_val.get("estimated_max_cost_usd", "0"), "pending.estimated_max_cost_usd")
    reconciled_calls = data.get("reconciled_calls")
    if reconciled_calls is None:
        reconciled_calls = []
    elif not isinstance(reconciled_calls, list):
        raise UsageIntegrityError("usage_corrupt", "invalid usage-state.json reconciled_calls field")
    for idx, r_val in enumerate(reconciled_calls):
        if not isinstance(r_val, dict):
            raise UsageIntegrityError("usage_corrupt", f"invalid reconciled_calls entry at index {idx}")
        if "ym" in r_val and r_val["ym"] is not None and not isinstance(r_val["ym"], str):
            raise UsageIntegrityError("usage_corrupt", f"invalid reconciled call ym at index {idx}")
        _to_decimal(r_val.get("cost_usd", "0"), "reconciled.cost_usd")
    return {
        "version": 1,
        "sealed": bool(data.get("sealed", False)),
        "months": dict(months),
        "pending_call": legacy_pending,
        "pending_calls": pending_calls,
        "reconciled_calls": list(reconciled_calls),
    }


def _strict_parse_month_file(
    path: Path,
    *,
    expected_month_state: dict[str, Any] | None = None,
) -> tuple[list[dict[str, Any]], int, str]:
    """Strictly parse and chain-verify a monthly usage JSONL file."""
    text = _read_text_nofollow(path)
    if text and not text.endswith("\n"):
        # An unterminated line indicates truncation/partial write.
        raise UsageIntegrityError("usage_corrupt", f"truncated trailing line in {path.name}")
    raw_lines = text.splitlines() if text else []
    prev_hex = ""
    rows: list[dict[str, Any]] = []
    committed_lines = int(expected_month_state.get("lines", 0)) if expected_month_state else 0
    committed_hash = str(expected_month_state.get("chain_sha256", "")) if expected_month_state else ""
    if committed_lines > len(raw_lines):
        raise UsageIntegrityError("usage_corrupt", f"usage history truncated in {path.name}")

    for idx, line in enumerate(raw_lines, start=1):
        try:
            row = json.loads(line)
        except ValueError as exc:
            raise UsageIntegrityError("usage_corrupt", f"malformed JSON in {path.name}:{idx}") from exc
        if not isinstance(row, dict):
            raise UsageIntegrityError("usage_corrupt", f"non-object row in {path.name}:{idx}")
        ts = row.get("ts")
        if type(ts) not in (int, float) or not math.isfinite(ts) or ts < 1577836800:
            raise UsageIntegrityError("usage_corrupt", f"invalid timestamp in {path.name}:{idx}")
        for key in ("input", "cached", "output"):
            val = row.get(key)
            if type(val) is not int or val < 0:
                raise UsageIntegrityError("usage_corrupt", f"invalid {key} count in {path.name}:{idx}")
        cw = row.get("cache_write", 0)
        if type(cw) is not int or cw < 0:
            raise UsageIntegrityError("usage_corrupt", f"invalid cache_write count in {path.name}:{idx}")
        prev_hex = _chain_step(prev_hex, (line + "\n").encode("utf-8"))
        if idx == committed_lines and committed_hash and prev_hex != committed_hash:
            raise UsageIntegrityError("usage_corrupt", f"usage chain hash mismatch in {path.name}")
        rows.append(row)

    if committed_lines == 0 and committed_hash:
        raise UsageIntegrityError("usage_corrupt", f"unexpected hash on empty {path.name}")
    return rows, len(raw_lines), prev_hex


def read_usage_state_checked(settings: Settings) -> dict[str, Any] | None:
    """Strictly validate and return usage-state.json for managed employees (or None if absent)."""
    return _read_state_checked(settings)


def strict_parse_usage_month(
    path: Path,
    *,
    expected_month_state: dict[str, Any] | None = None,
) -> tuple[list[dict[str, Any]], int, str]:
    """Strictly parse and hash-chain-verify a monthly usage JSONL file."""
    return _strict_parse_month_file(path, expected_month_state=expected_month_state)


def _ensure_not_sealed(settings: Settings, state: dict[str, Any] | None = None) -> None:
    if settings.employee.offboarding_sealed or (state is not None and state.get("sealed")):
        raise UsageIntegrityError("offboarding_sealed", "usage store is sealed for offboarding")


def _employee_price(settings: Settings) -> ModelPrice:
    price = settings.employee.model_price_usd
    if price is None:
        raise UsageIntegrityError("usage_corrupt", "employee.model_price_usd is required")
    return price


def begin_pending_call(
    settings: Settings,
    *,
    call_id: str,
    estimated_max_cost_usd: Decimal,
    session_id: str | None = None,
    now: float | None = None,
) -> None:
    """Journal an in-flight model call in usage-state.json before provider dispatch."""
    ts = now if now is not None else time.time()
    ym = time.strftime("%Y-%m", time.localtime(ts))
    folder = _folder(settings)
    with _lock:
        state = _read_state_checked(settings)
        _ensure_not_sealed(settings, state)
        folder.mkdir(parents=True, exist_ok=True)
        with exclusive_lock(folder / ".lock"):
            state = _read_state_checked(settings) or _empty_state()
            _ensure_not_sealed(settings, state)
            existing_pending = dict(state.get("pending_calls") or {})
            for p_cid, p_entry in list(existing_pending.items()):
                p_ym = str((p_entry or {}).get("ym") or ym)
                p_file = folder / f"{p_ym}.jsonl"
                p_state = state["months"].get(p_ym)
                if p_state and int(p_state.get("lines", 0)) > 0 and not p_file.exists():
                    raise UsageIntegrityError("usage_corrupt", f"missing usage file {p_file.name}")
                p_rows = (
                    _strict_parse_month_file(p_file, expected_month_state=p_state)[0]
                    if p_file.exists()
                    else []
                )
                if any(r.get("call_id") == p_cid for r in p_rows):
                    state["pending_calls"].pop(p_cid, None)
                    continue
                if active_call_cost(settings, p_cid) is None:
                    raise UsageIntegrityError("unreconciled_call", f"previous call {p_cid} awaits reconciliation")
            month_file = folder / f"{ym}.jsonl"
            if month_file.exists():
                _rows, count, digest = _strict_parse_month_file(
                    month_file, expected_month_state=state["months"].get(ym)
                )
                state["months"][ym] = {"lines": count, "chain_sha256": digest}
            else:
                state["months"].setdefault(ym, {"lines": 0, "chain_sha256": ""})
            entry = {
                "call_id": call_id,
                "ts": ts,
                "ym": ym,
                "session_id": session_id,
                "estimated_max_cost_usd": str(_to_decimal(estimated_max_cost_usd, "estimated_max_cost_usd")),
            }
            state.setdefault("pending_calls", {})[call_id] = entry
            state["pending_call"] = next(iter(state["pending_calls"].values()), None)
            _atomic_write_json(usage_state_path(settings), state)


def reconcile_pending_call(
    settings: Settings,
    *,
    call_id: str,
    book_conservative: bool = True,
    owner_reason: str | None = None,
) -> None:
    """Clear an interrupted pending_call, conservatively booking its max estimate by default."""
    folder = _folder(settings)
    with _lock, exclusive_lock(folder / ".lock"):
        state = _read_state_checked(settings)
        _ensure_not_sealed(settings, state)
        if state is None:
            raise UsageIntegrityError("usage_corrupt", "usage-state.json missing during reconciliation")
        pending_calls = dict(state.get("pending_calls") or {})
        pending = pending_calls.pop(call_id, None)
        if pending is None:
            raise UsageIntegrityError("unreconciled_call", f"no matching pending_call for {call_id}")
        ym = str(pending.get("ym") or time.strftime("%Y-%m", time.localtime(float(pending.get("ts") or time.time()))))
        month_file = folder / f"{ym}.jsonl"
        found_in_jsonl = False
        if month_file.exists():
            rows, count, digest = _strict_parse_month_file(
                month_file, expected_month_state=state["months"].get(ym)
            )
            found_in_jsonl = any(r.get("call_id") == call_id for r in rows)
            state["months"][ym] = {"lines": count, "chain_sha256": digest}
        if not found_in_jsonl:
            if not book_conservative:
                if not isinstance(owner_reason, str) or not owner_reason.strip():
                    raise UsageIntegrityError(
                        "usage_corrupt",
                        "clearing an uncommitted pending_call without booking requires explicit owner_reason",
                    )
            else:
                state["reconciled_calls"].append({
                    "call_id": call_id,
                    "ts": float(pending.get("ts") or time.time()),
                    "ym": ym,
                    "session_id": pending.get("session_id"),
                    "cost_usd": str(_to_decimal(pending.get("estimated_max_cost_usd", "0"), "estimated_max_cost_usd")),
                })
        state["pending_calls"] = pending_calls
        state["pending_call"] = next(iter(pending_calls.values()), None)
        _atomic_write_json(usage_state_path(settings), state)


def commit_employee_usage(settings: Settings, row: dict[str, Any], *, call_id: str | None = None) -> None:
    """Append one usage row and update usage-state.json atomically for managed employees."""
    if not isinstance(call_id, str) or not call_id.strip():
        raise UsageIntegrityError("usage_corrupt", "employee usage commit requires call_id")
    payload = dict(row)
    for field_name in ("input", "cached", "output"):
        val = payload.get(field_name)
        if type(val) is not int or val < 0:
            raise UsageIntegrityError("usage_corrupt", f"invalid {field_name} token count: {val!r}")
    cw = payload.get("cache_write", 0)
    if cw is not None and (type(cw) is not int or cw < 0):
        raise UsageIntegrityError("usage_corrupt", f"invalid cache_write token count: {cw!r}")
    if call_id is not None:
        payload["call_id"] = call_id
    ym = time.strftime("%Y-%m", time.localtime(payload["ts"]))
    raw_line = json.dumps(payload, separators=(",", ":")) + "\n"
    folder = _folder(settings)
    with _lock:
        state = _read_state_checked(settings)
        _ensure_not_sealed(settings, state)
        try:
            folder.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise UsageIntegrityError("usage_write_failed", str(exc)) from exc
        with exclusive_lock(folder / ".lock"):
            state = _read_state_checked(settings) or _empty_state()
            _ensure_not_sealed(settings, state)
            path = folder / f"{ym}.jsonl"
            if path.exists():
                _rows, count, prev_hex = _strict_parse_month_file(
                    path, expected_month_state=state["months"].get(ym)
                )
            else:
                count, prev_hex = 0, ""
            try:
                fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o640)
                with os.fdopen(fd, "a", encoding="utf-8") as fh:
                    fh.write(raw_line)
                    fh.flush()
                    os.fsync(fh.fileno())
            except OSError as exc:
                raise UsageIntegrityError("usage_write_failed", str(exc)) from exc
            new_hex = _chain_step(prev_hex, raw_line.encode("utf-8"))
            state["months"][ym] = {"lines": count + 1, "chain_sha256": new_hex}
            pending_calls = dict(state.get("pending_calls") or {})
            pending_calls.pop(call_id, None)
            state["pending_calls"] = pending_calls
            state["pending_call"] = next(iter(pending_calls.values()), None)
            _atomic_write_json(usage_state_path(settings), state)


def seal_usage(settings: Settings) -> None:
    """Seal usage-state.json against any future writes during offboarding (without creating usage/)."""
    folder = _folder(settings)
    if not folder.exists():
        return
    with _lock, exclusive_lock(folder / ".lock"):
        state = _read_state_checked(settings) or _empty_state()
        state["sealed"] = True
        _atomic_write_json(usage_state_path(settings), state)


def _load_employee_rows_and_reconciled(settings: Settings, ym: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Verify folder, state, hash chains, and pending_call for month ``ym``."""
    folder = _folder(settings)
    state = _read_state_checked(settings)
    if not folder.exists():
        if state is not None:
            raise UsageIntegrityError("usage_corrupt", "usage directory missing despite recorded state")
        return [], []
    if folder.is_symlink() or not folder.is_dir():
        raise UsageIntegrityError("usage_corrupt", "usage path is not a regular directory")
    if state is None and any(folder.glob("*.jsonl")):
        raise UsageIntegrityError("usage_corrupt", "usage-state.json missing while usage history exists")
    month_file = folder / f"{ym}.jsonl"
    month_state = (state or {}).get("months", {}).get(ym)
    if month_state and int(month_state.get("lines", 0)) > 0 and not month_file.exists():
        raise UsageIntegrityError("usage_corrupt", f"missing usage file {month_file.name}")

    rows: list[dict[str, Any]] = []
    if month_file.exists():
        rows, _count, _digest = _strict_parse_month_file(month_file, expected_month_state=month_state)

    reconciled = [r for r in (state or {}).get("reconciled_calls", []) if r.get("ym") == ym]
    pending_map = dict((state or {}).get("pending_calls") or {})
    for p_call_id, pending in pending_map.items():
        p_ym = str(pending.get("ym") or ym)
        p_rows = rows
        if p_ym != ym:
            p_file = folder / f"{p_ym}.jsonl"
            p_state = (state or {}).get("months", {}).get(p_ym)
            if p_state and int(p_state.get("lines", 0)) > 0 and not p_file.exists():
                raise UsageIntegrityError("usage_corrupt", f"missing usage file {p_file.name}")
            p_rows = _strict_parse_month_file(p_file, expected_month_state=p_state)[0] if p_file.exists() else []
        if not any(r.get("call_id") == p_call_id for r in p_rows):
            est_active = active_call_cost(settings, p_call_id)
            if est_active is None:
                raise UsageIntegrityError("unreconciled_call", f"unreconciled pending call {p_call_id}")
            if p_ym == ym:
                reserve = _to_decimal(
                    pending.get("estimated_max_cost_usd", str(est_active)),
                    "pending.estimated_max_cost_usd",
                )
                reconciled.append({"ym": ym, "cost_usd": str(reserve)})

    return rows, reconciled


def employee_month_spend(settings: Settings, *, now: float | None = None) -> Decimal:
    """Strictly compute this month's employee spend in USD from signed Decimal prices."""
    price = _employee_price(settings)
    ym = time.strftime("%Y-%m", time.localtime(now if now is not None else time.time()))
    rows, reconciled = _load_employee_rows_and_reconciled(settings, ym)
    total = Decimal("0")
    for row in rows:
        total += decimal_cost(price, row["input"], row["cached"], row["output"], cache_write_count(row))
    for item in reconciled:
        total += _to_decimal(item.get("cost_usd", "0"), "reconciled.cost_usd")
    return total


def employee_task_spend(settings: Settings, session_id: str, since: float) -> Decimal:
    """Strictly compute one employee task session's spend since ``since``."""
    price = _employee_price(settings)
    folder = _folder(settings)
    state = _read_state_checked(settings)
    if not folder.exists():
        if state is not None:
            raise UsageIntegrityError("usage_corrupt", "usage directory missing despite recorded state")
        return Decimal("0")
    if folder.is_symlink() or not folder.is_dir():
        raise UsageIntegrityError("usage_corrupt", "usage path is not a regular directory")
    if state is None and any(folder.glob("*.jsonl")):
        raise UsageIntegrityError("usage_corrupt", "usage-state.json missing while usage history exists")
    start = time.localtime(since)
    year, month = (start.tm_year, start.tm_mon - 1) if start.tm_mon > 1 else (start.tm_year - 1, 12)
    first_month = f"{year:04d}-{month:02d}"
    for m_name, m_meta in (state or {}).get("months", {}).items():
        if m_name >= first_month and int((m_meta or {}).get("lines", 0)) > 0:
            if not (folder / f"{m_name}.jsonl").exists():
                raise UsageIntegrityError("usage_corrupt", f"missing usage file {m_name}.jsonl")
    total = Decimal("0")
    pending_map = dict((state or {}).get("pending_calls") or {})
    seen_pending: set[str] = set()
    for path in sorted(folder.glob("*.jsonl")):
        if path.stem < first_month:
            continue
        m_state = (state or {}).get("months", {}).get(path.stem)
        rows, _c, _d = _strict_parse_month_file(path, expected_month_state=m_state)
        for row in rows:
            cid = row.get("call_id")
            if cid and cid in pending_map and path.stem == str(pending_map[cid].get("ym") or ""):
                seen_pending.add(cid)
            if row.get("session_id") == session_id and row["ts"] >= since:
                total += decimal_cost(price, row["input"], row["cached"], row["output"], cache_write_count(row))
    for p_call_id, pending in pending_map.items():
        if p_call_id in seen_pending:
            continue
        est_active = active_call_cost(settings, p_call_id)
        if est_active is None:
            raise UsageIntegrityError("unreconciled_call", f"unreconciled pending call {p_call_id}")
        if pending.get("session_id") == session_id and float(pending.get("ts", 0.0)) >= since:
            total += _to_decimal(
                pending.get("estimated_max_cost_usd", str(est_active)),
                "pending.estimated_max_cost_usd",
            )
    for item in (state or {}).get("reconciled_calls", []):
        if item.get("session_id") == session_id and float(item.get("ts", 0.0)) >= since:
            total += _to_decimal(item.get("cost_usd", "0"), "reconciled.cost_usd")
    return total


def _folder(settings: Settings) -> Path:
    return settings.state_dir / "usage"


def is_local(base_url: str | None) -> bool:
    try:
        host = (urlsplit(base_url or "").hostname or "").lower()
        if host in _LOCAL_HOSTS or host.endswith(".localhost"):
            return True
        return ipaddress.ip_address(host).is_loopback
    except (ValueError, TypeError, AttributeError):
        return False


def _append(settings: Settings, row: dict) -> None:
    folder = _folder(settings)
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / (time.strftime("%Y-%m", time.localtime(row["ts"])) + ".jsonl")
    line = json.dumps(row, separators=(",", ":")) + "\n"
    with _lock, exclusive_lock(folder / ".lock"):
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(line)


def record(
    settings: Settings,
    client: Any,
    response: Any,
    *,
    source: str,
    session_id: str | None = None,
    call_id: str | None = None,
) -> None:
    """Record one model call's token counts. Personal mode is best-effort; employee mode fails closed."""
    if getattr(getattr(settings, "employee", None), "enabled", False):
        _ensure_not_sealed(settings)
        counts = getattr(response, "usage", None)
        if counts is None:
            # Leave any pending_call un-cleared so an intervening resume cannot bypass reconciliation.
            from .lifecycle import suspension

            suspension.suspend(
                settings,
                "Model response omitted usage counts; failing closed",
                by="trigger",
                trigger="budget",
            )
            return
        row = {
            "ts": time.time(),
            "source": source,
            "session_id": session_id,
            "model": str(getattr(client, "model", "") or "unknown"),
            "local": is_local(getattr(client, "base_url", None)),
            "input": counts.input_tokens,
            "cached": counts.cached_input_tokens,
            "output": counts.output_tokens,
            "reasoning": getattr(counts, "reasoning_tokens", 0) or 0,
            "cache_write": getattr(counts, "cache_write_tokens", 0) or 0,
        }
        commit_employee_usage(settings, row, call_id=call_id)
        return

    try:
        counts = getattr(response, "usage", None)
        if counts is None or not settings.usage.enabled:
            return
        _append(settings, {
            "ts": time.time(),
            "source": source,
            "session_id": session_id,
            "model": str(getattr(client, "model", "") or "unknown"),
            "local": is_local(getattr(client, "base_url", None)),
            "input": counts.input_tokens,
            "cached": counts.cached_input_tokens,
            "output": counts.output_tokens,
            "reasoning": getattr(counts, "reasoning_tokens", 0) or 0,
            "cache_write": getattr(counts, "cache_write_tokens", 0) or 0,
        })
    except Exception:  # noqa: BLE001 - best effort, by design
        pass


def price_for(settings: Settings, model: str) -> ModelPrice | None:
    prices = {**_default_prices(), **settings.usage.prices}
    return prices.get(model)


def _cost(price: ModelPrice | None, local: bool, n_in: int, n_cached: int, n_out: int, n_cache_write: int = 0) -> float | None:
    if local:
        return 0.0
    if price is None:
        return None
    write_price = price.cache_write if price.cache_write is not None else 1.25 * price.input
    return (n_in * price.input + n_cached * price.cached_input + n_out * price.output + n_cache_write * write_price) / 1_000_000


def cache_write_count(row: dict) -> int:
    """A row's cache-write tokens: a whole non-negative count, or 0 (older rows have none)."""
    n = row.get("cache_write")
    return n if type(n) is int and n > 0 else 0


def _rows(settings: Settings, since: float):
    folder = _folder(settings)
    if not folder.is_dir():
        return
    # A timezone change can put an in-window call in the previous local month.
    start = time.localtime(since)
    year, month = (start.tm_year, start.tm_mon - 1) if start.tm_mon > 1 else (start.tm_year - 1, 12)
    first_month = f"{year:04d}-{month:02d}"
    latest = time.time() + 86400
    for path in sorted(folder.glob("*.jsonl")):
        if path.stem < first_month:
            continue
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeError):
            continue
        for line in lines:
            try:
                row = json.loads(line)
                ts = row["ts"]
                if type(ts) not in (int, float) or not math.isfinite(ts) or not 1577836800 <= ts <= latest:
                    continue
                counts = [row[k] for k in ("input", "cached", "output")]
                # Reject coercible strings, fractions and booleans too. Unrepresentable
                # counts cannot be used in floating-point cost estimates.
                if any(type(n) is not int or n < 0 or not math.isfinite(n) for n in counts):
                    continue
            except (ValueError, KeyError, TypeError, OverflowError, RecursionError):
                continue
            if ts >= since:
                yield row, ts, counts


def _bucket() -> dict:
    return {"calls": 0, "input": 0, "cached": 0, "output": 0, "reasoning": 0, "cost_usd": 0.0, "cost_complete": True}


def _add(bucket: dict, counts: list[int], cost: float | None, reasoning: int = 0) -> None:
    bucket["calls"] += 1
    bucket["reasoning"] += reasoning
    bucket["input"] += counts[0]
    bucket["cached"] += counts[1]
    bucket["output"] += counts[2]
    if cost is None:
        bucket["cost_complete"] = False
    else:
        bucket["cost_usd"] += cost


def summary(settings: Settings, days: int = 30, top_sessions: int = 10) -> dict:
    """Totals over the last ``days`` days: overall, per day, per model, per source and per session."""
    since = time.time() - days * 86400
    total, by_day, by_model, by_source, by_session = _bucket(), {}, {}, {}, {}
    for row, ts, counts in _rows(settings, since):
        model = str(row.get("model") or "unknown")
        local = bool(row.get("local"))
        cost = _cost(price_for(settings, model), local, *counts, cache_write_count(row))
        r = row.get("reasoning")
        reasoning = min(r, counts[2]) if isinstance(r, int) and not isinstance(r, bool) and r > 0 else 0
        _add(total, counts, cost, reasoning)
        _add(by_day.setdefault(time.strftime("%Y-%m-%d", time.localtime(ts)), _bucket()), counts, cost, reasoning)
        m = by_model.setdefault((model, local), dict(_bucket(), model=model, local=local, priced=local or price_for(settings, model) is not None))
        _add(m, counts, cost, reasoning)
        _add(by_source.setdefault(str(row.get("source") or "chat"), _bucket()), counts, cost, reasoning)
        sid = row.get("session_id")
        if isinstance(sid, str) and sid:
            s = by_session.setdefault(sid, dict(_bucket(), session_id=sid, last_ts=ts))
            s["last_ts"] = max(s["last_ts"], ts)
            _add(s, counts, cost, reasoning)

    def finish(bucket: dict) -> dict:
        if not bucket["cost_complete"] and bucket["cost_usd"] == 0:
            bucket["cost_usd"] = None
        elif bucket["cost_usd"] is not None:
            bucket["cost_usd"] = round(bucket["cost_usd"], 6)
        return bucket

    sessions = sorted(by_session.values(), key=lambda s: s["input"] + s["cached"] + s["output"], reverse=True)
    return {
        "days": days,
        "total": finish(total),
        "by_day": [dict(finish(b), day=d) for d, b in sorted(by_day.items())],
        "models": [finish(m) for m in sorted(by_model.values(), key=lambda m: m["input"] + m["cached"] + m["output"], reverse=True)],
        "sources": [dict(finish(b), source=s) for s, b in sorted(by_source.items())],
        "sessions": [finish(s) for s in sessions[:top_sessions]],
    }


def session_cost(settings: Settings, session_id: str, since: float) -> tuple[float, bool]:
    """Estimated cost of one conversation's model calls since a time (P5a task caps): (dollars, complete).

    Not complete when a model had no price; local models cost nothing.
    """
    total, complete = 0.0, True
    for row, _ts, counts in _rows(settings, since):
        if row.get("session_id") != session_id:
            continue
        cost = _cost(price_for(settings, str(row.get("model", ""))), bool(row.get("local")), *counts,
                     cache_write_count(row))
        if cost is None:
            complete = False
        else:
            total += cost
    return total, complete
