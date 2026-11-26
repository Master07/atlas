"""Apply workspace defaults identically for execution and policy dry runs."""
from pathlib import Path
from typing import Any


def workspace_args(name: str, args: dict[str, Any], workspace: Path) -> dict[str, Any]:
    args = dict(args)
    if name == 'shell_run' and not args.get('cwd'):
        args['cwd'] = str(workspace)
    if name.startswith('fs_'):
        keys = ('root',) if name == 'fs_search' else ('src', 'dst') if name == 'fs_move' else ('path',)
        for key in keys:
            value = args.get(key, '.' if name in ('fs_list', 'fs_search') else None)
            if isinstance(value, str) and not value.startswith('~') and not Path(value).is_absolute():
                args[key] = str(workspace.absolute() / value)
    return args
