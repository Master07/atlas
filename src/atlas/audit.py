"""Shareable decision records. Arguments and outputs never enter this file."""
import hashlib
import json
import logging
import math
import threading
from pathlib import Path
from ._filelock import exclusive_lock
from .logs import append_log
from .approvals import _redact_args

_lock = threading.Lock()
_log = logging.getLogger(__name__)

# Only these wordings may leave the computer in an export. A reason that is
# not one of them, even if it starts with "policy:", is not shareable.
_REASON_CATEGORIES = (
    'lifecycle suspended', 'lifecycle resumed', 'protected', 'deny', 'outside',
    'allowlist', 'scope', 'disabled', 'readonly', 'confirm', 'safe', 'auto', 'rejected',
)
SHAREABLE_REASONS = frozenset(
    {'policy decision', *(f'policy: {category}' for category in _REASON_CATEGORIES)}
)


#: Reasons Atlas writes itself from a fixed list (never from an argument), kept as they are.
_FIXED_REASONS = frozenset({'voice: transcribed', 'voice: refused'})


def safe_reason(reason, args):
    if reason in _FIXED_REASONS:
        return reason
    # Policy messages can interpolate fragments of an argument, not just its
    # whole value. Only fixed categories are shareable; UI approvals retain
    # the full reason. Never persist exception messages here.
    for category in _REASON_CATEGORIES:
        if category in reason.lower():
            return 'policy: ' + category
    return 'policy decision'


def _canonical_entry_hash(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    encoded = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _last_hash_in_file(path: Path, *, chunk_size: int = 8192) -> str:
    """Find the last hashed audit entry by scanning backward in bounded chunks."""
    try:
        size = path.stat().st_size
    except OSError:
        return ""
    if size <= 0:
        return ""
    try:
        with path.open("rb") as fh:
            pos = size
            carry = b""
            while pos > 0:
                read_len = min(chunk_size, pos)
                pos -= read_len
                fh.seek(pos)
                buf = fh.read(read_len) + carry
                parts = buf.split(b"\n")
                # If not at BOF, parts[0] may be a partial line; carry it to the next backward chunk.
                if pos > 0:
                    carry = parts[0]
                    candidates = parts[1:]
                else:
                    carry = b""
                    candidates = parts
                for raw in reversed(candidates):
                    line = raw.strip()
                    if not line:
                        continue
                    try:
                        row = json.loads(line.decode("utf-8"))
                        if isinstance(row, dict) and isinstance(row.get("hash"), str) and row["hash"]:
                            return row["hash"]
                    except (ValueError, UnicodeError):
                        continue
    except OSError:
        return ""
    return ""


def write(settings, record, args):
    record = dict(record, args=_redact_args(args if isinstance(args, dict) else {}))
    record['reason'] = safe_reason(record['reason'], args)
    with _lock:
        from .providers.errors import redact_values
        state_dir = Path(settings.state_dir)
        audit_path = state_dir / 'audit.jsonl'
        backup_path = state_dir / 'audit.jsonl.1'
        try:
            state_dir.mkdir(parents=True, exist_ok=True)
            with exclusive_lock(state_dir / '.audit.lock'):
                prev_hash = _last_hash_in_file(audit_path) or _last_hash_in_file(backup_path)
                # Redact the record itself, keys included, before hashing and serialising:
                # escaping (\") would otherwise hide a secret from the text-level check in append_log.
                clean = redact_values(record)
                clean['prev_hash'] = prev_hash
                clean['hash'] = _canonical_entry_hash(clean)
                line = json.dumps(clean, sort_keys=True)
                append_log(audit_path, line, settings.log_max_bytes)
        except OSError as exc:
            _log.warning("audit log write failed: %s", exc)


def verify_chain(settings_or_dir) -> tuple[bool, str, int, str, str]:
    """Verify the SHA-256 hash chain across ``audit.jsonl.1`` (if present) and ``audit.jsonl``.

    Returns ``(ok, detail, verified_count, first_hash, last_hash)``.
    """
    base = Path(settings_or_dir.state_dir) if hasattr(settings_or_dir, "state_dir") else Path(settings_or_dir)
    files = [p for p in (base / "audit.jsonl.1", base / "audit.jsonl") if p.is_file()]
    if not files:
        return True, "no audit entries", 0, "", ""

    prev = ""
    first_hash = ""
    count = 0
    seen_hashed = False
    for fpath in files:
        try:
            lines = fpath.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeError) as exc:
            return False, f"could not read {fpath.name}: {exc}", count, first_hash, prev
        for idx, raw in enumerate(lines, start=1):
            raw = raw.strip()
            if not raw:
                continue
            try:
                row = json.loads(raw)
            except ValueError:
                return False, f"corrupt JSON at {fpath.name}:{idx}", count, first_hash, prev
            if not isinstance(row, dict):
                return False, f"non-object entry at {fpath.name}:{idx}", count, first_hash, prev
            recorded_prev = row.get("prev_hash")
            recorded_hash = row.get("hash")
            if not isinstance(recorded_hash, str) or not recorded_hash:
                # Pre-L2 legacy unhashed lines are tolerated ONLY before the first hashed line.
                if seen_hashed:
                    return False, f"missing hash after chain start at {fpath.name}:{idx}", count, first_hash, prev
                count += 1
                continue
            if seen_hashed and recorded_prev != prev:
                return False, f"broken hash chain at {fpath.name}:{idx}", count, first_hash, prev
            expected = _canonical_entry_hash(row)
            if recorded_hash != expected:
                return False, f"hash mismatch at {fpath.name}:{idx}", count, first_hash, prev
            seen_hashed = True
            if not first_hash:
                first_hash = recorded_hash
            prev = recorded_hash
            count += 1
    return True, "ok", count, first_hash, prev


def read(settings, limit=100, before=None, tool=None, verdict=None, kind=None, cap=500):
    """Recent activity records, newest first.

    ``kind`` is one of the listed kinds of action; anything else is refused.
    ``cap`` bounds how many records a caller may take (the page uses 500;
    the export asks for more). Never returns argument values: those were
    reduced to shapes when the line was written.
    """
    if kind is not None:
        from .audit_export import KINDS, kind_of
        if kind not in KINDS:
            raise ValueError("That is not a kind of action.")
    else:
        kind_of = None
    records = []
    with _lock:
        for filename in ('audit.jsonl', 'audit.jsonl.1'):
            try:
                lines = (settings.state_dir/filename).read_text(encoding='utf-8').splitlines()
            except (OSError, UnicodeError):
                continue
            for line in reversed(lines):
                try:
                    row = json.loads(line)
                    if not isinstance(row, dict) or not isinstance(row.get('ts'), (int, float)):
                        continue
                    if before is not None and row['ts'] >= before: continue
                    if tool is not None and row.get('tool') != tool: continue
                    if verdict is not None and row.get('verdict') != verdict: continue
                    if isinstance(row.get('ts'), float) and not math.isfinite(row['ts']):
                        continue
                    if kind_of is not None and kind_of(row.get('tool')) != kind: continue
                    records.append(_finite(row))
                except (ValueError, TypeError):
                    continue
    return sorted(records, key=lambda r:r['ts'], reverse=True)[:max(0, min(limit, cap))]


def _finite(value):
    """A copy with non-finite numbers removed, so a damaged line can be sent as JSON.

    Walks nested records and lists. A non-finite number is dropped: a key in
    a record, or an item in a list. Must never raise because a value is not
    a number JSON can hold.
    """
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if isinstance(item, float) and not math.isfinite(item):
                continue
            out[key] = _finite(item)
        return out
    if isinstance(value, list):
        out = []
        for item in value:
            if isinstance(item, float) and not math.isfinite(item):
                continue
            out.append(_finite(item))
        return out
    return value
