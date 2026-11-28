"""Strict, portable permission declarations; paths remain as written."""
from __future__ import annotations

import ipaddress
import re
import tomllib

from .model import SkillError

KEYS = ('hosts', 'programs', 'read_paths', 'write_paths')
_HOST = re.compile(r'(?=.{1,253}\Z)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?\Z')
_PROGRAM = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.+-]*\Z')


def parse_manifest(source: bytes) -> dict[str, list[str]]:
    """Parse manifest bytes with tomllib, rejecting unknown structure."""
    if not isinstance(source, bytes) or len(source) > 64 * 1024:
        raise SkillError('manifest must be UTF-8 bytes, at most 64 KB')
    try:
        data = tomllib.loads(source.decode('utf-8'))
    except (UnicodeError, tomllib.TOMLDecodeError, RecursionError, MemoryError):
        raise SkillError('manifest is invalid TOML or too complex') from None
    if set(data) - {'permissions'}:
        raise SkillError('manifest has unknown tables or keys')
    permissions = data.get('permissions', {})
    if not isinstance(permissions, dict) or set(permissions) - set(KEYS):
        raise SkillError('manifest permissions has unknown keys or is not a table')
    result = {key: permissions.get(key, []) for key in KEYS}
    for key, values in result.items():
        if not isinstance(values, list) or any(not isinstance(v, str) for v in values):
            raise SkillError(f'manifest {key} must be a list of strings')
        for value in values:
            if not value or any(ord(c) < 32 or ord(c) == 127 for c in value):
                raise SkillError(f'manifest {key} entries must be nonempty plain text')
            if key == 'hosts':
                try:
                    ipaddress.ip_address(value)
                    valid = '%' not in value
                except ValueError:
                    valid = bool(_HOST.fullmatch(value))
                if not valid:
                    raise SkillError('manifest hosts must be exact hostnames or IPs, without schemes, ports or wildcards')
            elif key == 'programs':
                if not _PROGRAM.fullmatch(value) or value in {'.', '..'}:
                    raise SkillError('manifest programs must be bare program names, without paths or spaces')
            else:
                # Recognise both separators regardless of the host platform.
                parts = value.replace('\\', '/').split('/')
                if '..' in parts or (value.startswith('~') and not value.startswith('~/')):
                    raise SkillError(f'manifest {key} paths must be ~/…, absolute or workspace-relative, without ..')
    return result
