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
    from ..browser.actions import active_settings
    from ..lifecycle.file_record import capture_file_identity, record_file_write
    from ..tasks.locks import PathBusy, Stopped, writing

    f = _p(path)
    try:
        with writing(f):
            existed_before = os.path.lexists(f)
            prev_id, prev_sha = capture_file_identity(f) if existed_before else (None, "")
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
            record_file_write(
                active_settings(),
                f,
                existed_before=existed_before,
                prev_file_id=prev_id,
                prev_sha256=prev_sha,
            )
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
    from ..browser.actions import active_settings
    from ..lifecycle.file_record import record_dir_create

    d = _p(path)
    existed_before = os.path.lexists(d)
    d.mkdir(parents=True, exist_ok=True)
    record_dir_create(active_settings(), d, existed_before=existed_before)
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
    from ..browser.actions import active_settings
    from ..lifecycle.file_record import capture_file_identity, record_file_move
    from ..tasks.locks import PathBusy, Stopped, writing

    s, d = _p(src), _p(dst)
    # Moving into an existing folder writes folder/<name>: lock that file too, whichever it turns out to be (the
    # folder could appear between the check and the move).
    try:
        with writing(s, d, d / s.name):
            if not s.exists():
                return f"ERROR no such path: {s}"
            prev_id, prev_sha = capture_file_identity(s)
            final_dst = (d / s.name) if d.is_dir() else d
            dst_existed = os.path.lexists(final_dst)
            dst_prev_id, dst_prev_sha = capture_file_identity(final_dst) if dst_existed else (None, "")
            d.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(s), str(d))
            record_file_move(
                active_settings(),
                s,
                final_dst,
                dst_existed_before=dst_existed,
                prev_file_id=prev_id,
                prev_sha256=prev_sha,
                dst_prev_file_id=dst_prev_id,
                dst_prev_sha256=dst_prev_sha,
            )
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
    from ..browser.actions import active_settings
    from ..lifecycle.file_record import record_file_delete
    from ..tasks.locks import PathBusy, Stopped, writing

    p = _p(path)
    try:
        with writing(p):
            if not p.exists():
                return f"ERROR no such path: {p}"
            result = platform.current().trash(p)
            record_file_delete(active_settings(), p)
            return result
    except Stopped as exc:
        return str(exc)
    except PathBusy as exc:
        return f"ERROR {exc}"
