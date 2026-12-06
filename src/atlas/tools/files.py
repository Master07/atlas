from __future__ import annotations

import contextlib
import errno
import os
import re
import secrets
import shutil
import stat
import sys
from pathlib import Path

from .. import platform
from .base import tool

MAX_READ_BYTES = 200_000
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)


class _EmployeeDeny(Exception):
    pass


def _p(path: str) -> Path:
    return Path(path).expanduser()


def _emp_settings():
    from ..browser.actions import _settings
    from ..config import load_settings

    settings = _settings.get()
    if settings is None:
        try:
            cur = platform.current()
        except Exception:  # noqa: BLE001 - unsupported platform mock in unit tests
            return None
        if not hasattr(cur, "config_dir"):
            return None
        settings = load_settings()
    if not getattr(getattr(settings, "employee", None), "enabled", False):
        return None
    return settings


def _emp_resolve(path: Path, settings, *, write: bool) -> tuple[Path, tuple[str, ...]]:
    """Require strict lexical containment inside employee.task_dir and forbid secret/canary/git paths."""
    from ..employees.sandbox import is_forbidden_in_task_path

    emp = settings.employee
    if emp.task_dir is None:
        raise _EmployeeDeny("DENIED by employee boundary: employee.task_dir is not configured")
    raw_task_abs = Path(os.path.abspath(str(emp.task_dir)))
    task_root = Path(os.path.realpath(emp.task_dir))
    raw_abs = Path(os.path.abspath(str(path)))
    rel: Path | None = None
    for base in (raw_task_abs, task_root):
        try:
            rel = raw_abs.relative_to(base)
            break
        except ValueError:
            continue
    if rel is None:
        verb = "write" if write else "access"
        raise _EmployeeDeny(
            f"DENIED by employee boundary: resolved {verb} target {raw_abs} escapes task folder {task_root}"
        )
    parts = tuple(p for p in rel.parts if p not in ("", "."))
    for idx in range(len(parts)):
        prefix = task_root.joinpath(*parts[: idx + 1])
        reason = is_forbidden_in_task_path(prefix, canary_paths=emp.canary_paths, write=write)
        if reason:
            raise _EmployeeDeny(f"DENIED by employee boundary: {reason}")
    return task_root, parts


@contextlib.contextmanager
def _open_emp_dir(task_root: Path, rel_parts: tuple[str, ...], *, create_parents: bool = False):
    """Walk ``rel_parts`` from ``task_root`` via ``O_DIRECTORY | O_NOFOLLOW`` file descriptors."""
    opened: list[int] = []
    try:
        try:
            cur = os.open(task_root, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise _EmployeeDeny(f"DENIED by employee boundary: symlink traversal denied ({task_root})") from exc
            raise
        opened.append(cur)
        for part in rel_parts:
            if part in ("", ".", "..") or "/" in part or "\\" in part:
                raise _EmployeeDeny(f"DENIED by employee boundary: invalid path component {part!r}")
            if create_parents:
                try:
                    os.mkdir(part, 0o755, dir_fd=cur)
                except FileExistsError:
                    pass
                except OSError as exc:
                    if exc.errno == errno.ELOOP:
                        raise _EmployeeDeny(f"DENIED by employee boundary: symlink traversal denied ({part})") from exc
                    raise
            try:
                nxt = os.open(part, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW, dir_fd=cur)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise _EmployeeDeny(f"DENIED by employee boundary: symlink traversal denied ({part})") from exc
                if exc.errno == errno.ENOTDIR:
                    try:
                        st = os.lstat(part, dir_fd=cur)
                        if stat.S_ISLNK(st.st_mode):
                            raise _EmployeeDeny(
                                f"DENIED by employee boundary: symlink traversal denied ({part})"
                            ) from exc
                    except OSError:
                        pass
                raise
            opened.append(nxt)
            cur = nxt
        yield cur
    finally:
        for fd in reversed(opened):
            try:
                os.close(fd)
            except OSError:
                pass


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Compile a POSIX glob pattern supporting ``**`` segments across relative paths."""
    parts = [p for p in pattern.strip("/").split("/") if p and p != "."]
    if not parts:
        return re.compile(r"^$")
    out: list[str] = ["^"]
    idx = 0
    while idx < len(parts):
        seg = parts[idx]
        if seg == "**":
            if idx == len(parts) - 1:
                out.append(r"(?:.*/)?[^/]*")
            else:
                out.append(r"(?:.*/)?")
            idx += 1
            continue
        seg_re = []
        i = 0
        while i < len(seg):
            ch = seg[i]
            if ch == "*":
                seg_re.append(r"[^/]*")
            elif ch == "?":
                seg_re.append(r"[^/]")
            elif ch == "[":
                end = seg.find("]", i + 1)
                if end != -1:
                    body = seg[i + 1 : end]
                    if body.startswith("!"):
                        body = "^" + body[1:]
                    seg_re.append(f"[{body}]")
                    i = end + 1
                    continue
                seg_re.append(r"\[")
            else:
                seg_re.append(re.escape(ch))
            i += 1
        out.append("".join(seg_re))
        if idx < len(parts) - 1:
            out.append("/")
        idx += 1
    out.append("$")
    return re.compile("".join(out))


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
    emp_settings = _emp_settings()
    if emp_settings is not None:
        try:
            task_root, rel = _emp_resolve(d, emp_settings, write=False)
            if rel:
                with _open_emp_dir(task_root, rel[:-1]) as pfd:
                    st = os.lstat(rel[-1], dir_fd=pfd)
                    if stat.S_ISLNK(st.st_mode):
                        return "DENIED by employee boundary: symlinks cannot be listed in employee mode"
                    if stat.S_ISREG(st.st_mode):
                        return f"{d} is a file ({st.st_size} bytes)"
            from ..employees.sandbox import is_forbidden_in_task_path

            with _open_emp_dir(task_root, rel) as dfd:
                items: list[tuple[bool, str, str]] = []
                for name in os.listdir(dfd):
                    cand = task_root.joinpath(*rel, name)
                    if is_forbidden_in_task_path(cand, canary_paths=emp_settings.employee.canary_paths, write=False):
                        continue
                    try:
                        st = os.lstat(name, dir_fd=dfd)
                    except OSError:
                        continue
                    if stat.S_ISLNK(st.st_mode):
                        continue
                    is_file = not stat.S_ISDIR(st.st_mode)
                    entry_line = (
                        f"file  {name}  {st.st_size}B" if is_file else f"dir   {name}/"
                    )
                    items.append((is_file, name.lower(), entry_line))
                items.sort(key=lambda row: (row[0], row[1]))
                body = "\n".join(row[2] for row in items) if items else "(empty)"
                return f"{d}:\n{body}"
        except _EmployeeDeny as exc:
            return str(exc)
        except (FileNotFoundError, NotADirectoryError):
            return f"ERROR no such path: {d}"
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
    emp_settings = _emp_settings()
    if emp_settings is not None:
        try:
            task_root, rel = _emp_resolve(f, emp_settings, write=False)
            if not rel:
                return f"ERROR {f} is a directory; use fs_list"
            with _open_emp_dir(task_root, rel[:-1]) as dfd:
                st = os.lstat(rel[-1], dir_fd=dfd)
                if stat.S_ISLNK(st.st_mode):
                    return "DENIED by employee boundary: symlinks cannot be read in employee mode"
                if stat.S_ISDIR(st.st_mode):
                    return f"ERROR {f} is a directory; use fs_list"
                try:
                    fd = os.open(rel[-1], os.O_RDONLY | _O_NOFOLLOW, dir_fd=dfd)
                except OSError as exc:
                    if exc.errno == errno.ELOOP:
                        return "DENIED by employee boundary: symlinks cannot be read in employee mode"
                    raise
                with os.fdopen(fd, "rb") as fh:
                    data = fh.read(MAX_READ_BYTES)
        except _EmployeeDeny as exc:
            return str(exc)
        except (FileNotFoundError, NotADirectoryError):
            return f"ERROR no such file: {f}"
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError:
            return f"ERROR {f} is not valid UTF-8 text ({st.st_size} bytes)"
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
    emp_settings = _emp_settings()
    if emp_settings is not None:
        try:
            task_root, rel = _emp_resolve(f, emp_settings, write=True)
            if not rel:
                return "DENIED by employee boundary: cannot overwrite task root directory"
            leaf = rel[-1]
            with writing(f):
                with _open_emp_dir(task_root, rel[:-1], create_parents=True) as dfd:
                    existing_mode: int | None = None
                    try:
                        st = os.lstat(leaf, dir_fd=dfd)
                        if stat.S_ISLNK(st.st_mode):
                            return "DENIED by employee boundary: refusing to write through symlink"
                        if stat.S_ISDIR(st.st_mode):
                            return f"ERROR {f} is a directory"
                        if not overwrite:
                            return f"ERROR {f} already exists; pass overwrite=true to replace it"
                        existing_mode = st.st_mode & 0o7777
                    except FileNotFoundError:
                        pass
                    tmp_leaf = f".{leaf}.{secrets.token_hex(6)}.atlas-writing"
                    tmp_fd = os.open(
                        tmp_leaf,
                        os.O_RDWR | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW,
                        existing_mode if existing_mode is not None else 0o644,
                        dir_fd=dfd,
                    )
                    try:
                        if existing_mode is not None:
                            os.fchmod(tmp_fd, existing_mode)
                        with os.fdopen(tmp_fd, "w", encoding="utf-8") as fh:
                            fh.write(content)
                            fh.flush()
                        os.replace(tmp_leaf, leaf, src_dir_fd=dfd, dst_dir_fd=dfd)
                    except BaseException:
                        try:
                            os.unlink(tmp_leaf, dir_fd=dfd)
                        except OSError:
                            pass
                        raise
        except _EmployeeDeny as exc:
            return str(exc)
        except Stopped as exc:
            return str(exc)
        except PathBusy as exc:
            return f"ERROR {exc}"
        return f"wrote {len(content)} chars to {f}"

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
    emp_settings = _emp_settings()
    if emp_settings is not None:
        try:
            task_root, rel = _emp_resolve(d, emp_settings, write=True)
            with _open_emp_dir(task_root, rel, create_parents=True):
                pass
        except _EmployeeDeny as exc:
            return str(exc)
        return f"created directory {d}"
    existed_before = os.path.lexists(d)
    d.mkdir(parents=True, exist_ok=True)
    record_dir_create(active_settings(), d, existed_before=existed_before)
    return f"created directory {d}"


def _has_protected_descendant(
    task_root: Path,
    rel_parts: tuple[str, ...],
    parent_fd: int,
    leaf: str,
    canary_paths,
) -> str | None:
    """Reject moving/deleting directories containing a canary path or protected entry."""
    from ..employees.sandbox import is_forbidden_in_task_path

    fold_case = sys.platform in ("darwin", "win32")

    def _norm(p: Path) -> str:
        s = str(p).rstrip("/")
        return s.lower() if fold_case else s

    target_norm = _norm(task_root.joinpath(*rel_parts))
    for raw_c in canary_paths:
        for c_path in (Path(os.path.realpath(raw_c)), Path(os.path.abspath(str(raw_c)))):
            c_norm = _norm(c_path)
            if c_norm == target_norm or c_norm.startswith(target_norm + "/"):
                return f"operation affects planted canary path: {c_path}"

    st = os.lstat(leaf, dir_fd=parent_fd)
    if not stat.S_ISDIR(st.st_mode):
        return None

    def _scan_dir(cur_fd: int, cur_rel: tuple[str, ...], depth: int = 0) -> str | None:
        if depth > 64:
            return "directory nesting depth exceeds employee limit (64)"
        for child in os.listdir(cur_fd):
            if child.lower() == ".git":
                return "directory contains protected .git metadata"
            child_rel = (*cur_rel, child)
            cand = task_root.joinpath(*child_rel)
            if reason := is_forbidden_in_task_path(cand, canary_paths=canary_paths, write=True):
                return reason
            c_st = os.lstat(child, dir_fd=cur_fd)
            if stat.S_ISLNK(c_st.st_mode):
                return f"directory contains symlink: {child}"
            if stat.S_ISDIR(c_st.st_mode):
                sub_fd = os.open(child, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW, dir_fd=cur_fd)
                try:
                    if err := _scan_dir(sub_fd, child_rel, depth + 1):
                        return err
                finally:
                    os.close(sub_fd)
        return None

    leaf_fd = os.open(leaf, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW, dir_fd=parent_fd)
    try:
        return _scan_dir(leaf_fd, rel_parts)
    finally:
        os.close(leaf_fd)


def _unlink_tree_dir_fd(parent_fd: int, leaf: str, *, depth: int = 0) -> None:
    """Delete a file or verified non-symlink directory tree strictly within ``parent_fd``."""
    if depth > 64:
        raise _EmployeeDeny("DENIED by employee boundary: directory nesting depth exceeds employee limit (64)")
    st = os.lstat(leaf, dir_fd=parent_fd)
    if stat.S_ISLNK(st.st_mode):
        raise _EmployeeDeny(f"DENIED by employee boundary: symlinks cannot be deleted in employee mode ({leaf})")
    if not stat.S_ISDIR(st.st_mode):
        os.unlink(leaf, dir_fd=parent_fd)
        return
    sub_fd = os.open(leaf, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW, dir_fd=parent_fd)
    try:
        for child in os.listdir(sub_fd):
            _unlink_tree_dir_fd(sub_fd, child, depth=depth + 1)
    finally:
        os.close(sub_fd)
    os.rmdir(leaf, dir_fd=parent_fd)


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
    emp_settings = _emp_settings()
    if emp_settings is not None:
        try:
            task_root, rel_s = _emp_resolve(s, emp_settings, write=True)
            _, rel_d = _emp_resolve(d, emp_settings, write=True)
            _emp_resolve(d / s.name, emp_settings, write=True)
            if not rel_s or not rel_d:
                return "DENIED by employee boundary: cannot move task folder itself"
            if any(part.lower() == ".git" for part in rel_s):
                return "DENIED by employee boundary: moving .git is forbidden in employee mode"
            with writing(s, d, d / s.name):
                with (
                    _open_emp_dir(task_root, rel_s[:-1]) as src_pfd,
                    _open_emp_dir(task_root, rel_d[:-1], create_parents=True) as dst_pfd,
                ):
                    try:
                        s_st = os.lstat(rel_s[-1], dir_fd=src_pfd)
                    except FileNotFoundError:
                        return f"ERROR no such path: {s}"
                    if stat.S_ISLNK(s_st.st_mode):
                        return "DENIED by employee boundary: symlinks cannot be moved in employee mode"
                    if err := _has_protected_descendant(
                        task_root, rel_s, src_pfd, rel_s[-1], emp_settings.employee.canary_paths
                    ):
                        return f"DENIED by employee boundary: {err}"
                    try:
                        d_st = os.lstat(rel_d[-1], dir_fd=dst_pfd)
                        if stat.S_ISLNK(d_st.st_mode):
                            return "DENIED by employee boundary: refusing to move onto symlink"
                        if stat.S_ISDIR(d_st.st_mode):
                            dst_sub_fd = os.open(
                                rel_d[-1], os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW, dir_fd=dst_pfd
                            )
                            try:
                                try:
                                    target_st = os.lstat(rel_s[-1], dir_fd=dst_sub_fd)
                                    if stat.S_ISLNK(target_st.st_mode):
                                        return "DENIED by employee boundary: refusing to overwrite symlink"
                                except FileNotFoundError:
                                    pass
                                os.rename(rel_s[-1], rel_s[-1], src_dir_fd=src_pfd, dst_dir_fd=dst_sub_fd)
                            finally:
                                os.close(dst_sub_fd)
                        else:
                            os.rename(rel_s[-1], rel_d[-1], src_dir_fd=src_pfd, dst_dir_fd=dst_pfd)
                    except FileNotFoundError:
                        os.rename(rel_s[-1], rel_d[-1], src_dir_fd=src_pfd, dst_dir_fd=dst_pfd)
        except _EmployeeDeny as exc:
            return str(exc)
        except Stopped as exc:
            return str(exc)
        except PathBusy as exc:
            return f"ERROR {exc}"
        return f"moved {s} -> {d}"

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
    emp_settings = _emp_settings()
    if emp_settings is not None:
        from ..employees.sandbox import is_forbidden_in_task_path

        try:
            task_root, rel = _emp_resolve(base, emp_settings, write=False)
            rx = _glob_to_regex(pattern)
            hits: list[str] = []

            def walk(cur_fd: int, sub_parts: tuple[str, ...], depth: int = 0) -> None:
                if depth > 64:
                    raise _EmployeeDeny("DENIED by employee boundary: directory nesting depth exceeds employee limit (64)")
                if len(hits) >= 200:
                    return
                for name in sorted(os.listdir(cur_fd)):
                    if len(hits) >= 200:
                        return
                    entry_rel = (*sub_parts, name)
                    cand = task_root.joinpath(*rel, *entry_rel)
                    if is_forbidden_in_task_path(cand, canary_paths=emp_settings.employee.canary_paths, write=False):
                        continue
                    try:
                        st = os.lstat(name, dir_fd=cur_fd)
                    except OSError:
                        continue
                    if stat.S_ISLNK(st.st_mode):
                        continue
                    rel_posix = "/".join(entry_rel)
                    if rx.match(rel_posix):
                        hits.append(str(base.joinpath(*entry_rel)))
                    if stat.S_ISDIR(st.st_mode):
                        try:
                            sub_fd = os.open(name, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW, dir_fd=cur_fd)
                        except OSError:
                            continue
                        try:
                            walk(sub_fd, entry_rel, depth + 1)
                        finally:
                            os.close(sub_fd)

            with _open_emp_dir(task_root, rel) as base_fd:
                walk(base_fd, ())
            return "\n".join(hits) if hits else "(no matches)"
        except _EmployeeDeny as exc:
            return str(exc)
        except (FileNotFoundError, NotADirectoryError):
            return f"ERROR no such path: {base}"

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
    emp_settings = _emp_settings()
    if emp_settings is not None:
        try:
            task_root, rel = _emp_resolve(p, emp_settings, write=True)
            if not rel:
                return "DENIED by employee boundary: cannot delete task folder itself"
            if any(part.lower() == ".git" for part in rel):
                return "DENIED by employee boundary: deleting .git is forbidden in employee mode"
            with writing(p):
                with _open_emp_dir(task_root, rel[:-1]) as dfd:
                    try:
                        st = os.lstat(rel[-1], dir_fd=dfd)
                    except FileNotFoundError:
                        return f"ERROR no such path: {p}"
                    if stat.S_ISLNK(st.st_mode):
                        return "DENIED by employee boundary: symlinks cannot be deleted in employee mode"
                    if err := _has_protected_descendant(
                        task_root, rel, dfd, rel[-1], emp_settings.employee.canary_paths
                    ):
                        return f"DENIED by employee boundary: {err}"
                    _unlink_tree_dir_fd(dfd, rel[-1])
                    return f"deleted {p}"
        except _EmployeeDeny as exc:
            return str(exc)
        except (FileNotFoundError, NotADirectoryError):
            return f"ERROR no such path: {p}"
        except Stopped as exc:
            return str(exc)
        except PathBusy as exc:
            return f"ERROR {exc}"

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
