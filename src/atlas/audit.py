"""Shareable decision records. Arguments and outputs never enter this file."""
import json
import threading
from .logs import append_log
from .approvals import _redact_args

_lock = threading.Lock()


#: Reasons Atlas writes itself from a fixed list (never from an argument), kept as they are.
_FIXED_REASONS = frozenset({'voice: transcribed', 'voice: refused'})


def safe_reason(reason, args):
    if reason in _FIXED_REASONS:
        return reason
    # Policy messages can interpolate fragments of an argument, not just its
    # whole value. Only fixed categories are shareable; UI approvals retain
    # the full reason. Never persist exception messages here.
    for category in ('lifecycle suspended', 'lifecycle resumed', 'protected', 'deny', 'outside', 'allowlist', 'scope', 'disabled', 'readonly', 'confirm', 'safe', 'auto', 'rejected'):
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


def read(settings, limit=100, before=None, tool=None, verdict=None):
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
                    records.append(row)
                except (ValueError, TypeError):
                    continue
    return sorted(records, key=lambda r:r['ts'], reverse=True)[:max(0, min(limit, 500))]
