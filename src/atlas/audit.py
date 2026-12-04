"""Shareable decision records. Arguments and outputs never enter this file."""
import json
import math
import threading
from .logs import append_log
from .approvals import _redact_args

_lock = threading.Lock()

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


def write(settings, record, args):
    record = dict(record, args=_redact_args(args if isinstance(args, dict) else {}))
    record['reason'] = safe_reason(record['reason'], args)
    with _lock:
        from .providers.errors import redact_values
        # Redact the record itself, keys included, before serialising: escaping (\") would
        # otherwise hide a secret from the text-level check in append_log.
        append_log(settings.state_dir/'audit.jsonl', json.dumps(redact_values(record)), settings.log_max_bytes)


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
