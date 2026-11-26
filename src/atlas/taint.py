"""Bounded, exact 12-character overlap detection for approval review."""
from urllib.parse import urlsplit, parse_qsl


def strings(args, prefix=''):
    if isinstance(args, str):
        yield prefix, args
    elif isinstance(args, dict):
        for key, value in args.items():
            yield from strings(value, f'{prefix}.{key}' if prefix else str(key))
    elif isinstance(args, list):
        for i, value in enumerate(args):
            yield from strings(value, f'{prefix}.{i}')


def url_parts(args):
    out = {}
    for name, value in strings(args):
        try:
            parts = urlsplit(value)
            if parts.scheme in {'http', 'https'} and parts.hostname:
                out[name] = dict(scheme=parts.scheme, host=parts.hostname, port=parts.port,
                                 path=parts.path, query=[list(p) for p in parse_qsl(parts.query, keep_blank_values=True)])
        except ValueError:
            continue
    return out


def flags(args, record):
    # The record is capped at ingestion; total argument inspection is capped too.
    windows = {record[i:i+12] for i in range(max(0, len(record)-11))}
    remaining = 65536
    tainted = set()
    query_tainted = False
    candidates = [(name, v, True) for name, parts in url_parts(args).items() for _, v in parts['query']]
    candidates.extend((name, v, False) for name, v in strings(args))
    for name, value, query in candidates:
        value = value[:remaining]
        remaining -= len(value)
        if any(value[i:i+12] in windows for i in range(max(0, len(value)-11))):
            tainted.add(name)
            query_tainted |= query
        if remaining <= 0:
            break
    return dict(tainted=bool(tainted), tainted_args=sorted(tainted), query_has_tainted_text=query_tainted)
