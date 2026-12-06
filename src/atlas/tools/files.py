from __future__ import annotations

import os
import shutil
from pathlib import Path

from .. import platform
from .base import tool

MAX_READ_BYTES = 200_000


def _p(path: str) -> Path:
    return Path(path).expanduser()


@tool(
    "fs_list",
    "List the files and folders at a path.",
    {
        "type": "object",
        "properties": {
            "path": {"type": "string", "description": "Directory path. Defaults to '.'"}
        },
    },
)
def fs_list(path: str = ".") -> str:
    d = _p(path)
    if not d.exists():
        return f"ERROR no such path: {d}"
    if d.is_file():
        return f"{d} is a file ({d.stat().st_size} bytes)"
    lines = []
    for entry in sorted(d.iterdir(), key=lambda x: (x.is_file(), x.name.lower())):
        if entry.is_dir():
            lines.append(f"dir   {entry.name}/")
        else:
            lines.append(f"file  {entry.name}  {entry.stat().st_size}B")
    body = "\n".join(lines) if lines else "(empty)"
    return f"{d}:\n{body}"


def _employee_file_guard(path: Path, *, write: bool) -> str | None:
    """Enforce employee in-task secret/canary/git denies and symlink containment."""
    from ..browser.actions import _settings

    settings = _settings.get()
    if settings is None or not getattr(getattr(settings, "employee", None), "enabled", False):
        return None
    from ..employees.sandbox import is_forbidden_in_task_path

    emp = settings.employee
    reason = is_forbidden_in_task_path(path, canary_paths=emp.canary_paths, write=write)
    if reason:
        return f"DENIED by employee boundary: {reason}"
    task_root = Path(os.path.realpath(emp.task_dir or settings.workspace))
    if write or path.is_symlink() or path.parent.is_symlink():
        candidate = (
            path.resolve()
            if (path.is_symlink() or path.parent.is_symlink())
            else Path(os.path.realpath(path.parent)) / path.name
        )
        if candidate != task_root and task_root not in candidate.parents:
            verb = "write" if write else "read"
            return f"DENIED by employee boundary: resolved {verb} target {candidate} escapes task folder {task_root}"
    return None


@tool(
    "fs_read",
    "Read a text file and return its contents.",
    {
        "type": "object",
        "properties": {"path": {"type": "string"}},
        "required": ["path"],
    },
)
def fs_read(path: str) -> str:
    f = _p(path)
    if err := _employee_file_guard(f, write=False):
        return err
    if not f.exists():
        return f"ERROR no such file: {f}"
    if f.is_dir():
        return f"ERROR {f} is a directory; use fs_list"
    data = f.read_bytes()[:MAX_READ_BYTES]
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return f"ERROR {f} is not valid UTF-8 text ({f.stat().st_size} bytes)"
    return text


@tool(
    "fs_write",
    "Write text to a file (creates parent dirs). Refuses to overwrite unless overwrite=true.",
    {
        "type": "object",
        "properties": {
            "path": {"type": "string"},
            "content": {"type": "string"},
            "overwrite": {"type": "boolean", "default": False},
        },
        "required": ["path", "content"],
    },
    risk="confirm",
)
def fs_write(path: str, content: str, overwrite: bool = False) -> str:
    from ..tasks.locks import PathBusy, Stopped, writing

    f = _p(path)
    if err := _employee_file_guard(f, write=True):
        return err
    try:
        with writing(f):
            if f.exists() and not overwrite:
                return f"ERROR {f} already exists; pass overwrite=true to replace it"
            f.parent.mkdir(parents=True, exist_ok=True)
            # Written beside the file and moved into place, so a reader never sees half of it. A symlink is
            # written through (as before), and an existing file keeps its permissions.
            real = f.resolve() if f.is_symlink() else f
            # A new, unpredictable temporary file created exclusively (never through a link someone planted).
            import tempfile
            fd, tmp_name = tempfile.mkstemp(prefix=f".{real.name}.", suffix=".atlas-writing", dir=real.parent)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(content)
                if real.exists():
                    os.chmod(tmp_name, real.stat().st_mode & 0o7777)
                os.replace(tmp_name, real)
            except BaseException:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
                raise
    except Stopped as exc:
        return str(exc)
    except PathBusy as exc:
        return f"ERROR {exc}"
    return f"wrote {len(content)} chars to {f}"


@tool(
    "fs_mkdir",
    "Create a directory (and parents).",
    {
        "type": "object",
        "properties": {"path": {"type": "string"}},
        "required": ["path"],
    },
    risk="confirm",
)
def fs_mkdir(path: str) -> str:
    d = _p(path)
    if err := _employee_file_guard(d, write=True):
        return err
    d.mkdir(parents=True, exist_ok=True)
    return f"created directory {d}"


@tool(
    "fs_move",
    "Move or rename a file or directory.",
    {
        "type": "object",
        "properties": {"src": {"type": "string"}, "dst": {"type": "string"}},
        "required": ["src", "dst"],
    },
    risk="confirm",
)
def fs_move(src: str, dst: str) -> str:
    from ..tasks.locks import PathBusy, Stopped, writing

    s, d = _p(src), _p(dst)
    if err := _employee_file_guard(s, write=False):
        return err
    if err := _employee_file_guard(d, write=True):
        return err
    if err := _employee_file_guard(d / s.name, write=True):
        return err
    # Moving into an existing folder writes folder/<name>: lock that file too, whichever it turns out to be (the
    # folder could appear between the check and the move).
    try:
        with writing(s, d, d / s.name):
            if not s.exists():
                return f"ERROR no such path: {s}"
            d.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(s), str(d))
    except Stopped as exc:
        return str(exc)
    except PathBusy as exc:
        return f"ERROR {exc}"
    return f"moved {s} -> {d}"


@tool(
    "fs_search",
    "Find files by glob pattern under a root directory.",
    {
        "type": "object",
        "properties": {
            "pattern": {"type": "string", "description": "e.g. '**/*.py'"},
            "root": {"type": "string", "default": "."},
        },
        "required": ["pattern"],
    },
)
def fs_search(pattern: str, root: str = ".") -> str:
    base = _p(root)
    if not base.exists():
        return f"ERROR no such path: {base}"
    hits = [str(p) for p in base.glob(pattern)][:200]
    return "\n".join(hits) if hits else "(no matches)"


@tool(
    "fs_delete",
    "Delete a file or directory by moving it to the Trash (recoverable).",
    {
        "type": "object",
        "properties": {"path": {"type": "string"}},
        "required": ["path"],
    },
    risk="confirm",
)
def fs_delete(path: str) -> str:
    from ..tasks.locks import PathBusy, Stopped, writing

    p = _p(path)
    if err := _employee_file_guard(p, write=True):
        return err
    try:
        with writing(p):
            if not p.exists():
                return f"ERROR no such path: {p}"
            return platform.current().trash(p)
    except Stopped as exc:
        return str(exc)
    except PathBusy as exc:
        return f"ERROR {exc}"
