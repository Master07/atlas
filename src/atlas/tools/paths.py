"""Apply workspace defaults identically for execution and policy dry runs."""
from pathlib import Path
from typing import Any


def workspace_args(name: str, args: dict[str, Any], workspace: Path) -> dict[str, Any]:
    args = dict(args)
    if name in ('browser_open', 'web_fetch') and isinstance(args.get('url'), str):
        args['url'] = normalize_url(args['url'])
    if name == 'shell_run':
        value = args.get('cwd')
        if not value:
            args['cwd'] = str(workspace)
        elif isinstance(value, str) and not value.startswith('~') and not Path(value).is_absolute():
            args['cwd'] = str(workspace.absolute() / value)
    if name.startswith('fs_'):
        keys = ('root',) if name == 'fs_search' else ('src', 'dst') if name == 'fs_move' else ('path',)
        for key in keys:
            value = args.get(key, '.' if name in ('fs_list', 'fs_search') else None)
            if isinstance(value, str) and not value.startswith('~') and not Path(value).is_absolute():
                args[key] = str(workspace.absolute() / value)
    return args


def normalize_url(value: str) -> str:
    """Add HTTPS only to unambiguous bare hosts, leaving explicit schemes alone."""
    import ipaddress
    import re
    from urllib.parse import urlsplit

    if not value or any(c.isspace() for c in value) or value.startswith(('/', '.', '~')):
        return value
    # Parsing as an authority handles bracketed IPv6 and host:port without
    # mistaking localhost:8000 for an explicit URL scheme.
    try:
        parsed = urlsplit('//' + value)
        host = parsed.hostname or ''
        port = parsed.port  # also validates the port range
    except ValueError:
        return value
    if parsed.username is not None or parsed.password is not None:
        return value
    authority = value.split('/', 1)[0].split('?', 1)[0].split('#', 1)[0]
    if ':' in authority and not (authority.startswith('[') or
                                 (port is not None and authority.endswith(':' + str(port)))):
        return value
    try:
        ipaddress.ip_address(host)
        is_host = True
    except ValueError:
        labels = host.rstrip('.').split('.')
        is_host = host == 'localhost' or (
            len(labels) > 1 and not labels[-1].isdigit() and
            all(re.fullmatch(r'[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?', label)
                for label in labels)
        )
    return 'https://' + value if is_host else value


def http_url_error(url: str) -> str | None:
    """Give a useful error before starting a browser or making a request."""
    from urllib.parse import urlsplit

    try:
        parsed = urlsplit(url)
        if parsed.scheme in ('http', 'https') and parsed.hostname:
            _ = parsed.port
            return None
    except ValueError:
        pass
    return 'ERROR URL must start with http:// or https:// and include a host'
