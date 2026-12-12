"""Reading a role pack's files safely, and checking their characters and layout (E7).

One job: turn a folder on disk into `{relative path: bytes}` without ever following a link, and
refuse any entry, character or folder that isn't allowed. Signing, parsing and loading live in
`role_pack.py`; installing in `role_pack_install.py`.

What this module must never do: follow a link (in the pack, or in the last step to an installed
pack's folder), read a file with more than one hard link, judge an entry by metadata other than
the descriptor it actually opened, or let an invisible character through, in raw text or after a
parser decodes an escape.
"""
from __future__ import annotations

import ctypes
import os
import re
import stat
import sys
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .signing import SigningError

PACK_MANIFEST = "pack.toml"
PACK_SIG = "pack.sig"
POINTER = "evaluation/pointer.toml"
MAX_FILE_BYTES = 64 * 1024
MAX_FILES = 128

FILE_NAME = re.compile(r"^[a-z0-9][a-z0-9._-]{0,80}$")
_TOP_LEVEL = frozenset({PACK_MANIFEST, PACK_SIG, "never.md", "playbooks", "checklists", "standards",
                        "examples", "evaluation"})
_DIRS = frozenset({"playbooks", "checklists", "standards", "examples", "evaluation"})
_FLAT_DIRS = {"checklists": (".md",), "standards": (".md", ".toml"), "examples": (".md",)}
_BAD_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})
# Unicode default-ignorable code points that are not already format (Cf) characters: they render as
# nothing and can hide text (U+034F combining grapheme joiner, Hangul fillers, Khmer inherent vowels,
# Mongolian and other variation selectors, shorthand format controls, tag characters).
_DEFAULT_IGNORABLE = (
    (0x034F, 0x034F), (0x115F, 0x1160), (0x17B4, 0x17B5), (0x180B, 0x180F), (0x3164, 0x3164),
    (0xFE00, 0xFE0F), (0xFFA0, 0xFFA0), (0x1BCA0, 0x1BCA3), (0xE0000, 0xE0FFF),
)

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)

# An installed pack: folders at most 0750, files at most 0640, all in the employee's control group.
MOUNTED_DIR_MODE = 0o750
MOUNTED_FILE_MODE = 0o640


class RolePackError(SigningError):
    """A role pack that must not be loaded. Fail closed: the employee doesn't run on it."""

    def __init__(self, detail: str, *, code: str = "role_pack_invalid") -> None:
        super().__init__(code, detail)


# --- characters --------------------------------------------------------------------------------

def _hidden(char: str) -> bool:
    code = ord(char)
    return unicodedata.category(char) in _BAD_CATEGORIES or any(lo <= code <= hi for lo, hi in _DEFAULT_IGNORABLE)


def check_text(text: str, where: str) -> None:
    """Refuse any character a person can't see or that could reorder text.

    Allowed whitespace: newline, tab, and a carriage return only as part of CRLF. Refused: every
    other control character (Cc), format characters such as zero-width spaces, bidi overrides and
    the byte-order mark (Cf), surrogates (Cs), private use (Co), unassigned code points (Cn),
    line/paragraph separators (Zl, Zp), and the other Unicode default-ignorable code points (for
    example U+034F and variation selectors).
    """
    for index, char in enumerate(text):
        if char in "\n\t":
            continue
        if char == "\r" and text[index + 1:index + 2] == "\n":
            continue
        if _hidden(char):
            line = text.count("\n", 0, index) + 1
            raise RolePackError(f"{where} line {line} holds a hidden or control character (U+{ord(char):04X})")


def check_decoded(value: Any, where: str) -> None:
    """Check every string a parser produced: keys and values, recursively.

    A YAML or TOML escape such as `\\u202e` is plain ASCII in the file and only becomes the hidden
    character after parsing, so the raw-text check can't see it; this one can. Newline and tab stay
    allowed (block scalars hold them).
    """
    if isinstance(value, str):
        for char in value:
            if char not in "\n\t" and _hidden(char):
                raise RolePackError(f"{where} holds a hidden or control character (U+{ord(char):04X}) once decoded")
    elif isinstance(value, dict):
        for key, item in value.items():
            check_decoded(key, where)
            check_decoded(item, where)
    elif isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            check_decoded(item, where)


def decode(raw: bytes, where: str) -> str:
    """Strict UTF-8, then `check_text`."""
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise RolePackError(f"{where} is not valid UTF-8") from exc
    check_text(text, where)
    return text


# --- the file tree -----------------------------------------------------------------------------

@dataclass(frozen=True)
class _Policy:
    """What the walk demands of each entry, judged on the opened descriptor's metadata."""

    expected_owner_uid: int | None = None
    mounted: bool = False
    expected_gid: int | None = None


def _check_owner_and_mode(st: os.stat_result, where: str, policy: _Policy, *, is_dir: bool) -> None:
    if policy.expected_owner_uid is not None and st.st_uid != int(policy.expected_owner_uid):
        raise RolePackError(f"{where} is not owned by the owner")
    mode = stat.S_IMODE(st.st_mode)
    if mode & 0o022:
        raise RolePackError(f"{where} is writable by others than its owner")
    if not is_dir and mode & 0o111:
        raise RolePackError(f"{where} must not be executable")
    if policy.mounted:
        allowed = MOUNTED_DIR_MODE if is_dir else MOUNTED_FILE_MODE
        if mode & ~allowed:
            raise RolePackError(f"{where} has mode {oct(mode)}; an installed pack allows at most {oct(allowed)}")
        if policy.expected_gid is not None and st.st_gid != int(policy.expected_gid):
            raise RolePackError(f"{where} is not in the employee's control group")


def _read_file_at(dir_fd: int, name: str, where: str, policy: _Policy) -> bytes:
    try:
        fd = os.open(name, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK, dir_fd=dir_fd)
    except OSError as exc:
        raise RolePackError(f"cannot open {where} without following links: {exc.strerror}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise RolePackError(f"{where} is not a regular file")
        if st.st_nlink != 1:
            raise RolePackError(f"{where} has {st.st_nlink} hard links (must be exactly one)")
        if st.st_size > MAX_FILE_BYTES:
            raise RolePackError(f"{where} is larger than {MAX_FILE_BYTES} bytes")
        _check_owner_and_mode(st, where, policy, is_dir=False)
        if policy.mounted:
            _refuse_acl(fd, where)
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_FILE_BYTES:
                raise RolePackError(f"{where} grew past {MAX_FILE_BYTES} bytes while being read")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _open_dir_at(dir_fd: int | None, name: str | Path, where: str) -> int:
    try:
        return os.open(name, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW, dir_fd=dir_fd)
    except OSError as exc:
        raise RolePackError(f"cannot open {where} without following links: {exc.strerror}") from exc


def _walk(dir_fd: int, rel: str, out: dict[str, bytes], dirs: set[str], policy: _Policy, *, depth: int) -> None:
    if depth > 2:
        raise RolePackError(f"{rel or 'pack'} is nested too deeply")
    try:
        names = sorted(os.listdir(dir_fd))
    except OSError as exc:
        raise RolePackError(f"cannot list {rel or 'pack'}: {exc.strerror}") from exc
    for name in names:
        where = f"{rel}/{name}" if rel else name
        if name.startswith(".") or not (FILE_NAME.fullmatch(name) or name == "SKILL.md"):
            raise RolePackError(f"{where} is a hidden or badly named entry")
        try:
            st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        except OSError as exc:
            raise RolePackError(f"{where} changed while being read: {exc.strerror}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise RolePackError(f"{where} is a link (never followed)")
        if stat.S_ISDIR(st.st_mode):
            child = _open_dir_at(dir_fd, name, where)
            try:
                # Judged by what was actually opened, so a folder swapped in after the stat above
                # is refused rather than read.
                opened = os.fstat(child)
                if not stat.S_ISDIR(opened.st_mode) or (opened.st_dev, opened.st_ino) != (st.st_dev, st.st_ino):
                    raise RolePackError(f"{where} changed while being read")
                _check_owner_and_mode(opened, where, policy, is_dir=True)
                if policy.mounted:
                    _refuse_acl(child, where)
                dirs.add(where)
                _walk(child, where, out, dirs, policy, depth=depth + 1)
            finally:
                os.close(child)
        elif stat.S_ISREG(st.st_mode):
            if len(out) >= MAX_FILES:
                raise RolePackError(f"pack holds more than {MAX_FILES} files")
            out[where] = _read_file_at(dir_fd, name, where, policy)
        else:
            raise RolePackError(f"{where} is not a regular file or folder")


def _trusted_uids(policy: _Policy) -> frozenset[int]:
    owner = policy.expected_owner_uid if policy.expected_owner_uid is not None else os.geteuid()
    return frozenset({0, int(owner)})


def _check_folder_on_the_way(st: os.stat_result, here: Path, trusted: frozenset[int]) -> None:
    if st.st_uid not in trusted:
        raise RolePackError(f"{here} is not owned by root or the owner")
    if stat.S_IMODE(st.st_mode) & 0o022 and not st.st_mode & stat.S_ISVTX:
        raise RolePackError(f"{here} is writable by others, so a folder inside it could be swapped")


def _resolve_through_system_links(path: Path, trusted: frozenset[int] = frozenset({0})) -> Path:
    """The real path of `path`, resolved as the system would, one name at a time.

    `..` is applied to the folder reached so far (never cut from the text first, which a link before
    it would make wrong). Every folder passed through, including inside a link's target, must be owned
    by root or the owner and not writable by others (sticky folders aside), and every link must be a
    system link: owned by root, in a root-owned folder nobody else can write (macOS's /var, /tmp, /etc).
    """
    path = Path(path)
    start = path if path.is_absolute() else Path(os.getcwd()) / path
    pending = list(start.parts[1:])
    real = Path("/")
    hops = 0
    while pending:
        part = pending.pop(0)
        if part in ("", "."):
            continue
        if part == "..":
            # The system passes through `real` before going up, so it must be a folder that passes too.
            try:
                here = os.stat(real)
                if not stat.S_ISDIR(here.st_mode):
                    raise RolePackError(f"{real} is not a folder")
                _check_folder_on_the_way(here, real, trusted)
                _refuse_acl_at(real)
            except OSError as exc:
                raise RolePackError(f"cannot read {real}: {exc.strerror}") from exc
            real = real.parent
            continue
        nxt = real / part
        try:
            holder = os.stat(real)
            if not stat.S_ISDIR(holder.st_mode):
                raise RolePackError(f"{real} is not a folder")
            _check_folder_on_the_way(holder, real, trusted)
            _refuse_acl_at(real)
            st = os.lstat(nxt)
        except OSError as exc:
            raise RolePackError(f"cannot read {nxt}: {exc.strerror}") from exc
        if not stat.S_ISLNK(st.st_mode):
            real = nxt
            continue
        if st.st_uid != 0 or holder.st_uid != 0 or stat.S_IMODE(holder.st_mode) & 0o022:
            raise RolePackError(f"{nxt} is a link that isn't a system link; the control folder's path must not hold one")
        hops += 1
        if hops > 40:
            raise RolePackError(f"{path} goes through too many links")
        target = Path(os.readlink(nxt))
        if target.is_absolute():
            real = Path("/")
            pending = list(target.parts[1:]) + pending
        else:
            pending = list(target.parts) + pending
    return real


_O_SEARCH = getattr(os, "O_PATH", 0) or getattr(os, "O_SEARCH", 0)
_NO_ACL_SUPPORT = {getattr(__import__("errno"), n) for n in ("ENOTSUP", "EOPNOTSUPP", "ENOSYS")
                   if hasattr(__import__("errno"), n)}
_ACL_MSG = "{} has an access-control list that grants rights; an installed pack allows only plain modes"


_ACL_FIRST_ENTRY, _ACL_NEXT_ENTRY, _ACL_EXTENDED_DENY = 0, -1, 2  # <sys/acl.h>


def _darwin_acl_grants(acl: int, lib: Any) -> bool:
    """True when a macOS ACL has any entry that isn't a deny (deny-only entries take rights away, never add
    them). Each entry's type is read with acl_get_tag_type, never guessed from the ACL's text form."""
    entry = ctypes.c_void_p()
    which = _ACL_FIRST_ENTRY
    while True:
        if lib.acl_get_entry(ctypes.c_void_p(acl), which, ctypes.byref(entry)) != 0:
            return False  # no more entries
        tag = ctypes.c_int(0)
        if lib.acl_get_tag_type(entry, ctypes.byref(tag)) != 0 or tag.value != _ACL_EXTENDED_DENY:
            return True  # an allow entry, or one that can't be read (so can't be shown harmless)
        which = _ACL_NEXT_ENTRY


def _darwin_check(acl: int, where: str) -> None:
    lib = _darwin_libc()
    if not acl:
        err = ctypes.get_errno()
        if err in (0, 2) or err in _NO_ACL_SUPPORT:  # ENOENT: no ACL
            return
        raise RolePackError(f"cannot tell whether {where} has an access-control list (errno {err})")
    try:
        if _darwin_acl_grants(acl, lib):
            raise RolePackError(_ACL_MSG.format(where))
    finally:
        lib.acl_free(ctypes.c_void_p(acl))


def _linux_check(names_fn: Any, where: str, *, ancestor: bool = False) -> None:
    try:
        names = names_fn()
    except OSError as exc:
        if exc.errno in _NO_ACL_SUPPORT or exc.errno == 2:  # no ACL support, or nothing there to have one
            return
        raise RolePackError(f"cannot tell whether {where} has an access-control list: {exc.strerror}") from exc
    # A default ACL only shapes what is created later; on a folder the path merely passes through, only the
    # access ACL (rights on the folder itself) matters. The control folder and the pack refuse both.
    refused = ("system.posix_acl_access",) if ancestor else ("system.posix_acl_access", "system.posix_acl_default")
    if any(n in refused for n in names):
        raise RolePackError(_ACL_MSG.format(where))


def _refuse_acl(fd: int, where: str) -> None:
    """Refuse an opened entry whose access-control list grants rights the mode bits don't show."""
    if sys.platform == "darwin":
        lib = _darwin_libc()
        if lib is not None:
            ctypes.set_errno(0)
            _darwin_check(lib.acl_get_fd_np(fd, 0x00000100), where)  # ACL_TYPE_EXTENDED
    elif hasattr(os, "listxattr"):
        _linux_check(lambda: os.listxattr(fd), where)


def _refuse_acl_at(path: Path, *, ancestor: bool = True) -> None:
    """The same, by name (not followed): a folder on the way to the control folder, or (ancestor=False) the
    control folder itself."""
    if sys.platform == "darwin":
        lib = _darwin_libc()
        if lib is not None:
            ctypes.set_errno(0)
            _darwin_check(lib.acl_get_link_np(os.fsencode(str(path)), 0x00000100), str(path))
    elif hasattr(os, "listxattr"):
        _linux_check(lambda: os.listxattr(str(path), follow_symlinks=False), str(path), ancestor=ancestor)


def acl_problem(path: Path) -> str | None:
    """Plain-English reason the control folder `path`, or a folder on the way to it, fails the installed-pack
    ACL rules, or None. For provisioning, so it accepts exactly what the pack loader accepts."""
    path = Path(path)
    try:
        for folder in reversed(path.parents):
            _refuse_acl_at(folder, ancestor=True)
        _refuse_acl_at(path, ancestor=False)
    except RolePackError as exc:
        return str(exc)
    return None


_LIBC: Any = None


def _darwin_libc() -> Any:
    global _LIBC
    if _LIBC is None:
        try:
            lib = ctypes.CDLL("libc.dylib", use_errno=True)
            lib.acl_get_fd_np.restype = ctypes.c_void_p
            lib.acl_get_fd_np.argtypes = [ctypes.c_int, ctypes.c_int]
            lib.acl_get_link_np.restype = ctypes.c_void_p
            lib.acl_get_link_np.argtypes = [ctypes.c_char_p, ctypes.c_int]
            lib.acl_get_entry.restype = ctypes.c_int
            lib.acl_get_entry.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.POINTER(ctypes.c_void_p)]
            lib.acl_get_tag_type.restype = ctypes.c_int
            lib.acl_get_tag_type.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)]
            lib.acl_free.argtypes = [ctypes.c_void_p]
            _LIBC = lib
        except (OSError, AttributeError):
            _LIBC = False
    return _LIBC or None


def _open_control_dir(path: Path, policy: _Policy) -> int:
    """Open the control folder from `/`, one folder at a time, never following a link.

    The path is first resolved through system links only (`_resolve_through_system_links`). Every
    folder on the way must be owned by root or the owner, and writable by nobody else unless it is a
    sticky folder (like /tmp), where the next folder must then be root's or the owner's. Folders on the
    way are opened for lookup only where the system allows it, so a root folder at 0711 is fine.
    """
    trusted = _trusted_uids(policy)
    real = _resolve_through_system_links(path, trusted)
    parts = real.parts[1:]
    fd = os.open("/", (_O_SEARCH or os.O_RDONLY) | _O_DIRECTORY)
    try:
        for index, part in enumerate(parts):
            _check_folder_on_the_way(os.fstat(fd), Path(*real.parts[: index + 1]), trusted)
            last = index == len(parts) - 1
            flags = (os.O_RDONLY if last or not _O_SEARCH else _O_SEARCH) | _O_DIRECTORY | _O_NOFOLLOW
            try:
                child = os.open(part, flags, dir_fd=fd)
            except OSError as exc:
                raise RolePackError(
                    f"cannot open {Path(*real.parts[: index + 2])} without following links: {exc.strerror}"
                ) from exc
            os.close(fd)
            fd = child
        st = os.fstat(fd)
        if st.st_uid not in trusted:
            raise RolePackError(f"{real} is not owned by root or the owner")
        return fd
    except BaseException:
        os.close(fd)
        raise


def control_group_gid(employee: str) -> int | None:
    """The gid of the employee's control group (`_atlas_ctl_<name>`), or None where it isn't set up."""
    try:
        import grp

        return grp.getgrnam(f"_atlas_ctl_{employee}").gr_gid
    except (ImportError, KeyError):
        return None


def _open_mounted_root(root: Path, policy: _Policy, expected_gid: int | None) -> tuple[int, int]:
    """Open an installed pack from the employee's control folder.

    The control folder is reached without following any link but system ones (`_open_control_dir`);
    it must be owned by the owner, have no rights for others and no group write (at most `0750`),
    and, when the control group exists on this computer, belong to it. The pack is opened relative
    to it without following a link. Returns `(pack fd, the control folder's group id)`.
    """
    parent_fd = _open_control_dir(root.parent, policy)
    try:
        pst = os.fstat(parent_fd)
        if policy.expected_owner_uid is not None and pst.st_uid != int(policy.expected_owner_uid):
            raise RolePackError(f"{root.parent} is not owned by the owner")
        if stat.S_IMODE(pst.st_mode) & ~0o750:
            raise RolePackError(f"{root.parent} has mode {oct(stat.S_IMODE(pst.st_mode))}; it must be at most 0o750")
        _refuse_acl(parent_fd, str(root.parent))
        if expected_gid is not None and pst.st_gid != int(expected_gid):
            raise RolePackError(f"{root.parent} is not in the employee's control group")
        return _open_dir_at(parent_fd, root.name, f"role pack folder {root}"), pst.st_gid
    finally:
        os.close(parent_fd)


def read_pack_tree(
    root: Path,
    *,
    expected_owner_uid: int | None = None,
    mounted: bool = False,
    expected_gid: int | None = None,
    dirs: set[str] | None = None,
) -> dict[str, bytes]:
    """Every file in the pack, by relative POSIX path, read without following any link.

    `mounted` is for a pack installed in an employee's control folder: it is opened from that
    folder (see `_open_mounted_root`, which also checks the folder against `expected_gid`), and
    every entry must be at most `0750` (folders) or `0640` (files) and in the control folder's group.
    Any file-system error while reading becomes a `RolePackError`. Folder paths are added to `dirs` when given, so
    `check_dirs` can refuse an empty or unexpected folder.
    """
    root = Path(root)
    policy = _Policy(expected_owner_uid=expected_owner_uid, mounted=mounted)
    try:
        if mounted:
            root_fd, gid = _open_mounted_root(root, policy, expected_gid)
            policy = _Policy(expected_owner_uid=expected_owner_uid, mounted=True, expected_gid=gid)
        else:
            root_fd = _open_dir_at(None, root, f"role pack folder {root}")
        try:
            st = os.fstat(root_fd)
            if not stat.S_ISDIR(st.st_mode):
                raise RolePackError(f"{root} is not a folder")
            _check_owner_and_mode(st, "pack folder", policy, is_dir=True)
            if mounted:
                _refuse_acl(root_fd, "pack folder")
            out: dict[str, bytes] = {}
            _walk(root_fd, "", out, dirs if dirs is not None else set(), policy, depth=0)
            return out
        finally:
            os.close(root_fd)
    except OSError as exc:
        raise RolePackError(f"the role pack changed or vanished while being read: {exc.strerror or exc}") from exc


# --- layout --------------------------------------------------------------------------------------

def check_dirs(dirs: set[str], paths: set[str]) -> None:
    """Every folder must be part of the layout, and every playbook folder must hold its SKILL.md."""
    for folder in sorted(dirs):
        parts = folder.split("/")
        if len(parts) == 1 and parts[0] in _DIRS:
            continue
        if len(parts) == 2 and parts[0] == "playbooks":
            if f"{folder}/SKILL.md" not in paths:
                raise RolePackError(f"{folder} holds no SKILL.md")
            continue
        raise RolePackError(f"{folder}/ is not part of the role pack layout")


def check_layout(paths: set[str]) -> None:
    """Refuse any file outside the fixed layout (the `role_pack` module docstring)."""
    for path in paths:
        parts = path.split("/")
        top = parts[0]
        if top not in _TOP_LEVEL:
            raise RolePackError(f"{path} is not part of the role pack layout")
        if len(parts) == 1:
            if top not in (PACK_MANIFEST, PACK_SIG, "never.md"):
                raise RolePackError(f"{path} must be a folder")
            continue
        if top == "evaluation":
            if path != POINTER:
                raise RolePackError(f"{path}: only {POINTER} may exist under evaluation/")
        elif top == "playbooks":
            if len(parts) != 3 or parts[2] != "SKILL.md":
                raise RolePackError(f"{path}: playbooks/ holds only <name>/SKILL.md")
        elif top in _FLAT_DIRS:
            if len(parts) != 2 or not parts[1].endswith(_FLAT_DIRS[top]):
                raise RolePackError(f"{path}: {top}/ holds only {', '.join(_FLAT_DIRS[top])} files")
        else:
            raise RolePackError(f"{path} must be a file")
    for required in (PACK_MANIFEST, PACK_SIG, "never.md", POINTER):
        if required not in paths:
            raise RolePackError(f"role pack is missing {required}")
    if not any(p.startswith("playbooks/") for p in paths):
        raise RolePackError("role pack has no playbooks")
