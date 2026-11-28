"""Strict, portable permission declarations; paths remain as written."""
from __future__ import annotations

import ipaddress
import re
import tomllib

from .model import SkillError

KEYS = ('hosts', 'programs', 'read_paths', 'write_paths')
_HOST = re.compile(r'(?=.{1,253}\Z)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?\Z')
_PROGRAM = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.+-]*\Z')

TOP_FOLDER_REASON = ("This tool can't be allowed to write to your workspace's top folder, "
                     "because that would include Atlas's own files. Choose a subfolder such as reports/.")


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
            if key == 'write_paths' and value == '':
                raise SkillError(TOP_FOLDER_REASON)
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


def validate_manifest_paths(permissions, settings) -> None:
    """Reject unsafe capabilities before approval; runtime policy still applies.

    Use the policy normalizer for aliases, links and Windows forms. Fold case
    conservatively even on case-sensitive hosts so a saved grant stays portable.
    """
    from pathlib import Path, PureWindowsPath
    from ..config import default_config_dir
    from ..platform import PolicyError, effective_platform, normpath
    from ..safety.policy import _protected_paths

    def normal(value, *, relative=False):
        value = str(value)
        absolute = Path(value).is_absolute()
        if effective_platform() == 'win32':
            # Drive-relative paths have ambient per-drive cwd semantics. Refuse
            # them rather than interpreting them against the process directory.
            win = PureWindowsPath(value)
            if win.drive and not win.is_absolute():
                raise PolicyError('drive-relative path')
            absolute = win.is_absolute() or bool(win.root)
        if relative and not absolute and not value.startswith('~'):
            value = str(settings.workspace.absolute() / value)
        return tuple(part.casefold() for part in normpath(value).parts)

    def within(path, root):
        return path[:len(root)] == root

    try:
        workspace = normal(settings.workspace.absolute())
        protected = [normal(p) for p in _protected_paths(settings)]
        private = [normal(p) for p in [*settings.policy.effective_deny_paths(),
                                      settings.state_dir.resolve(), default_config_dir().resolve()]]
        for key in ('read_paths', 'write_paths'):
            for value in permissions[key]:
                path = normal(value, relative=True)
                action = 'write to' if key == 'write_paths' else 'read'
                if key == 'write_paths' and within(workspace, path):
                    raise SkillError(TOP_FOLDER_REASON)
                if any(within(path, root) for root in private):
                    raise SkillError(f"This tool can't be allowed to {action} Atlas's private folders or your denied paths. Choose another folder.")
                if key == 'write_paths' and any(within(path, root) or within(root, path) for root in protected):
                    raise SkillError("This tool can't be allowed to write to Atlas's own files. Choose a subfolder such as reports/.")
    except (PolicyError, OSError, RuntimeError):
        raise SkillError("This tool can't be allowed to use a path Atlas cannot safely resolve. Choose another folder.") from None
