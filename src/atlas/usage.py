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

import ipaddress
import json
import math
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from ._filelock import exclusive_lock
from .config import ModelPrice, Settings, _default_prices

_lock = threading.Lock()
_LOCAL_HOSTS = {"localhost"}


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


def record(settings: Settings, client: Any, response: Any, *, source: str, session_id: str | None = None) -> None:
    """Record one model call's token counts. Never raises: usage must not break a chat."""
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
            "reasoning": counts.reasoning_tokens,
            "cache_write": getattr(counts, "cache_write_tokens", 0),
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
