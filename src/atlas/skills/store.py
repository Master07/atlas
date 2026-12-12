"""On-disk skill storage: ``<workspace>/skills/<name>/SKILL.md``.

The store is the only writer of skill files: it writes straight to disk (never
through ``fs_write``) and keeps append-only version history as plain files
under ``<workspace>/skills/.history/<name>/v<N>.md`` for routines, or
``v<N>/{SKILL.md,manifest.toml,tool.py}`` for tools. Enabled/disabled state
lives in ``<state_dir>/skills.json`` so toggling never creates a version.
"""

from __future__ import annotations

import errno
import json
import os
import re
import stat
import time
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path

from .._filelock import exclusive_lock
from ..config import Settings
from ..platform.base import effective_platform
from .model import NAME_RE, Skill, SkillError, SkillNotFound, parse, render, validate

SKILL_FILENAME = "SKILL.md"
HISTORY_DIRNAME = ".history"
STATE_FILENAME = "skills.json"
_HISTORY_RE = re.compile(r"^v(\d+)(?:\.md)?$")


def _read_text_guarded(path: Path, *, binary: bool = False) -> str | bytes:
    """Read a SKILL.md/history file, refusing links (N5).

    On POSIX the file is opened with ``O_NOFOLLOW`` so a symlink swapped in
    after the guard fails with ``ELOOP`` instead of being followed. A file
    with more than one hard link is refused outright: a second name for the
    same bytes breaks the "one skill, one file" assumption the guard checks.
    Raises :class:`FileNotFoundError` when missing and :class:`OSError` (or
    :class:`UnicodeDecodeError`) otherwise, like :meth:`Path.read_text`.
    """
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode) and st.st_nlink > 1:
            raise OSError(
                f"refusing {path}: {st.st_nlink} hard links to one file "
                "(not followed)"
            )
        handle = os.fdopen(fd, "rb") if binary else os.fdopen(fd, "r", encoding="utf-8")
    except BaseException:
        os.close(fd)
        raise
    with handle:
        return handle.read()


def _write_all(fd: int, data: bytes) -> None:
    """Write every byte; ``os.write`` may write short."""
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        view = view[written:]


def _is_link(path: Path) -> bool:
    """True when ``path`` itself is a symlink or a Windows junction/reparse point.

    Only the final component is examined (no following). ``os.path.isjunction``
    exists on Python 3.12+, which this project requires; the ``getattr`` keeps
    older interpreters working, where the resolve-inside check below still
    catches junctions that point outside the tree on a real Windows host.
    """
    try:
        if path.is_symlink():
            return True
    except OSError:
        return False
    isjunction = getattr(os.path, "isjunction", None)
    if isjunction is None:
        return False
    try:
        return bool(isjunction(path))
    except OSError:
        return False


@dataclass
class SkillSummary:
    name: str
    version: int | None  # None when the file on disk is malformed
    enabled: bool
    available: bool
    reason: str  # "" when available
    triggers: list[str]
    error: str | None = None  # set when the file on disk is malformed
    description: str = ""


class SkillStore:
    def __new__(cls, settings: Settings, *args, **kwargs):
        # An employee never reads or writes `<workspace>/skills/`: every construction of the
        # store, at every call site, gets the signed read-only role pack instead (E7). Doing it
        # here means no call site can forget the switch.
        if cls is SkillStore and _employee_mode(settings):
            return super().__new__(RolePackSkillStore)
        return super().__new__(cls)

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    # --- paths -----------------------------------------------------------
    @property
    def skills_dir(self) -> Path:
        return Path(self.settings.workspace) / "skills"

    @property
    def history_dir(self) -> Path:
        return self.skills_dir / HISTORY_DIRNAME

    @property
    def state_path(self) -> Path:
        return Path(self.settings.state_dir) / STATE_FILENAME

    def skill_path(self, name: str) -> Path:
        if not isinstance(name, str) or not NAME_RE.match(name):
            raise SkillNotFound(f"no such skill: {name!r}")
        # Every read and write path goes through here (or _history_path, which
        # calls here): links are refused before anything is followed.
        self._guard(name)
        return self.skills_dir / name / SKILL_FILENAME

    def _history_path(self, name: str, version: int) -> Path:
        self.skill_path(name)  # validates the name shape (no ../ escapes)
        path = self.history_dir / name / f"v{version}.md"
        problem = self._link_problem_for(path, f".history/{name}/v{version}.md")
        if problem is not None:
            raise SkillError(problem)
        return path

    def _guard(self, name: str) -> None:
        """Refuse when any on-disk location for ``name`` is unsafe to touch.

        ``skills/``, ``skills/<name>``, ``.history/`` and ``.history/<name>``
        must not be symlinks or junctions, and every resolved location must
        stay inside the skills tree. Called before any read or write.
        """
        for path, what in (
            (self.skills_dir, "skills/"),
            (self.history_dir, ".history/"),
            (self.skills_dir / name, f"skills/{name}"),
            (self.skills_dir / name / SKILL_FILENAME, f"skills/{name}/SKILL.md"),
            (self.history_dir / name, f".history/{name}"),
        ):
            problem = self._link_problem_for(path, what)
            if problem is not None:
                raise SkillError(problem)

    def _link_problem_for(self, path: Path, what: str) -> str | None:
        """Why ``path`` must not be followed, or None when it is safe."""
        if _is_link(path):
            return f"refusing {what}: {path} is a symlink or junction (not followed)"
        try:
            root = self.skills_dir.resolve()
            target = path.resolve()
        except OSError as exc:
            return f"refusing {what}: cannot resolve {path}: {exc}"
        if target != root and root not in target.parents:
            return f"refusing {what}: {path} resolves outside the skills tree"
        return None

    # --- reads -----------------------------------------------------------
    def list_skills(self) -> list[SkillSummary]:
        """Every skill on disk, sorted by name; malformed files are reported, never fatal."""
        out: list[SkillSummary] = []
        skills_dir = self.skills_dir
        if _is_link(skills_dir) or not skills_dir.is_dir():
            return out  # a linked skills root is never followed
        try:
            children = sorted(skills_dir.iterdir(), key=lambda p: p.name)
        except OSError:
            return out
        for entry in children:
            if entry.name == HISTORY_DIRNAME or not NAME_RE.match(entry.name):
                continue
            link_problem = self._entry_link_problem(entry)
            if link_problem is not None:
                out.append(
                    SkillSummary(
                        name=entry.name,
                        version=None,
                        enabled=self.is_enabled(entry.name),
                        available=False,
                        reason=f"malformed SKILL.md: {link_problem}",
                        triggers=[],
                        error=link_problem,
                    )
                )
                continue
            if not entry.is_dir():
                continue
            path = entry / SKILL_FILENAME
            if not path.is_file():
                continue
            try:
                skill = self.load(entry.name)
            except (SkillError, OSError, UnicodeDecodeError) as exc:
                out.append(
                    SkillSummary(
                        name=entry.name,
                        version=None,
                        enabled=self.is_enabled(entry.name),
                        available=False,
                        reason=f"malformed SKILL.md: {exc}",
                        triggers=[],
                        error=str(exc),
                    )
                )
                continue
            if skill.name != entry.name:
                problem = (
                    f"name {skill.name!r} does not match its folder {entry.name!r}"
                )
                out.append(
                    SkillSummary(
                        name=entry.name,
                        version=None,
                        enabled=self.is_enabled(entry.name),
                        available=False,
                        reason=f"malformed SKILL.md: {problem}",
                        triggers=[],
                        error=problem,
                    )
                )
                continue
            out.append(self._summarize(skill))
        return out

    def _entry_link_problem(self, entry: Path) -> str | None:
        """Why a listed skill must not be followed, or None when it is safe.

        Covers the skill dir, its SKILL.md and its history dir, so a linked
        history shows up as malformed in ``skills list`` and ``atlas doctor``.
        Nothing here follows a link: ``_is_link`` is lexical and ``resolve``
        is only used for the inside-tree comparison.
        """
        for path, what in (
            (entry, f"skills/{entry.name}"),
            (entry / SKILL_FILENAME, f"skills/{entry.name}/SKILL.md"),
            (self.history_dir / entry.name, f".history/{entry.name}"),
        ):
            problem = self._link_problem_for(path, what)
            if problem is not None:
                return problem
        return None

    def _summarize(self, skill: Skill) -> SkillSummary:
        available, reason = self._availability(skill)
        return SkillSummary(
            name=skill.name,
            version=skill.version,
            enabled=self.is_enabled(skill.name),
            available=available,
            reason=reason,
            triggers=list(skill.triggers),
            description=skill.description,
        )

    def _availability(self, skill: Skill) -> tuple[bool, str]:
        if skill.platforms is None:
            return True, ""
        plat = effective_platform()
        if plat in skill.platforms:
            return True, ""
        return False, f"not available on {plat} (platforms: {', '.join(skill.platforms)})"

    def load(self, name: str) -> Skill:
        """Load and validate a skill; raises :class:`SkillNotFound` or :class:`SkillError`."""
        path = self.skill_path(name)
        try:
            text = _read_text_guarded(path)
        except FileNotFoundError:
            raise SkillNotFound(f"no such skill: {name!r}") from None
        except (OSError, UnicodeDecodeError) as exc:
            raise SkillError(f"skill {name!r} cannot be read: {exc}") from exc
        skill = parse(text)
        if skill.name != name:
            raise SkillError(
                f"skill {name!r} file names a different skill: {skill.name!r}"
            )
        self._load_tool_files(skill, path.parent)
        return skill

    def _load_tool_files(self, skill: Skill, folder: Path) -> None:
        if skill.kind != "tool":
            return
        from .manifest import parse_manifest
        from .tool import validate_tool

        try:
            for filename in ("tool.py", "manifest.toml"):
                path = folder / filename
                problem = self._link_problem_for(path, str(path))
                if problem:
                    raise SkillError(problem)
            skill.code = _read_text_guarded(folder / "tool.py")
            manifest_bytes = _read_text_guarded(folder / "manifest.toml", binary=True)
            parse_manifest(manifest_bytes)
            skill.manifest = manifest_bytes.decode("utf-8")
        except (OSError, UnicodeError) as exc:
            raise SkillError(f"cannot read tool files: {exc}") from exc
        validate_tool(skill)

    def load_version(self, name: str, version: int) -> Skill:
        path = self._history_path(name, version)
        bundle = self.history_dir / name / f"v{version}"
        if bundle.exists() or _is_link(bundle):
            problem = self._link_problem_for(bundle, str(bundle))
            if problem:
                raise SkillError(problem)
            path = bundle / SKILL_FILENAME
            problem = self._link_problem_for(path, str(path))
            if problem:
                raise SkillError(problem)
        try:
            text = _read_text_guarded(path)
        except FileNotFoundError:
            raise SkillNotFound(f"no v{version} of skill {name!r}") from None
        except (OSError, UnicodeDecodeError) as exc:
            raise SkillError(f"skill {name!r} v{version} cannot be read: {exc}") from exc
        skill = parse(text)
        self._load_tool_files(skill, path.parent)
        return skill

    def history(self, name: str) -> list[int]:
        """Saved version numbers, oldest first."""
        self.skill_path(name)  # validates the shape and refuses links first
        folder = self.history_dir / name
        if not folder.is_dir():
            return []
        try:
            names = [p.name for p in folder.iterdir()]
        except OSError:
            return []
        versions = []
        for filename in names:
            match = _HISTORY_RE.match(filename)
            if match:
                problem = self._link_problem_for(folder / filename, str(folder / filename))
                if problem:
                    raise SkillError(problem)
                versions.append(int(match.group(1)))
        return sorted(versions)

    def match_trigger(self, text: str) -> str | None:
        """The enabled, available skill whose trigger exactly equals ``text``.

        Comparison is case-insensitive on trimmed text. Save-time validation
        keeps triggers unique, so at most one skill can match.
        """
        want = text.strip().lower()
        if not want:
            return None
        for summary in self.list_skills():
            if not summary.enabled or not summary.available or summary.error:
                continue
            for trigger in summary.triggers:
                if trigger.strip().lower() == want:
                    return summary.name
        return None

    def next_version(self, name: str) -> int:
        """The version a save would assign (the current max plus one)."""
        return self._current_version(name) + 1

    def validate_for_save(self, skill: Skill) -> None:
        """Everything ``save`` checks before writing (so callers can pre-check)."""
        validate(skill)
        if skill.kind == "tool":
            from .tool import validate_tool
            from .manifest import parse_manifest, validate_manifest_paths
            validate_tool(skill)
            validate_manifest_paths(parse_manifest(skill.manifest.encode('utf-8')), self.settings)
        self._check_trigger_conflicts(skill)

    # --- writes ----------------------------------------------------------
    def save(self, skill: Skill) -> int:
        """Validate and save a skill, returning the new version number.

        The version is always assigned here: the value on the given skill is
        ignored. Every save also appends to the ``.history`` folder, so history
        is append-only and rollbacks are just new saves.
        """
        self.validate_for_save(skill)
        # Links are refused before the lock is even taken, so not even the
        # lock file is created outside the workspace; re-checked under the
        # lock to narrow the swap-after-check window.
        self._guard(skill.name)
        with exclusive_lock(self.skills_dir / ".lock"):
            self._guard(skill.name)
            # Re-checked under the lock: two concurrent saves must not both
            # pass and then claim the same trigger.
            self._check_trigger_conflicts(skill)
            previous = self._current_version(skill.name)
            version = previous + 1
            skill.version = version
            content = render(skill)
            # History first, then SKILL.md: a crash between the two leaves the
            # attempted version in history with SKILL.md on its previous
            # version, so the current version is always in history.
            # Both writes go through _safe_atomic_write: on POSIX every
            # component is opened O_DIRECTORY|O_NOFOLLOW and the tmp file
            # and rename stay inside the parent dir fd, so a swap after
            # the guard above is refused instead of followed (B6).
            history_path = self._history_path(skill.name, version)
            skill_path = self.skill_path(skill.name)
            if skill.kind == "tool":
                from .codecheck import normalize_source
                bundle = self.history_dir / skill.name / f"v{version}"
                files = {
                    SKILL_FILENAME: content,
                    "tool.py": normalize_source(skill.code),
                    "manifest.toml": normalize_source(skill.manifest),
                }
                for folder in (bundle, skill_path.parent):
                    for filename in files:
                        problem = self._link_problem_for(folder / filename, str(folder / filename))
                        if problem:
                            raise SkillError(problem)
                # Disable before publishing any code, including edits to an enabled tool.
                self._set_enabled_state(skill.name, False)
                for filename, text in files.items():
                    self._safe_atomic_write(bundle / filename, text)
                for filename in ("manifest.toml", "tool.py", SKILL_FILENAME):
                    self._safe_atomic_write(skill_path.parent / filename, files[filename])
            else:
                self._safe_atomic_write(history_path, content)
                self._safe_atomic_write(skill_path, content)
            return version

    def _current_version(self, name: str) -> int:
        candidates = self.history(name)
        path = self.skills_dir / name / SKILL_FILENAME
        if path.is_file():
            try:
                candidates.append(parse(_read_text_guarded(path)).version)
            except (SkillError, OSError, UnicodeDecodeError, ValueError):
                pass  # unparseable file: history alone decides the next version
        return max(candidates) if candidates else 0

    @staticmethod
    def _atomic_write(path: Path, content: str) -> None:
        tmp = path.with_name(path.name + ".tmp")
        # newline="" keeps "\n" on Windows too, so SKILL.md is byte-identical
        # on every platform (render() output round-trips exactly).
        tmp.write_text(content, encoding="utf-8", newline="")
        os.replace(tmp, path)

    def _safe_atomic_write(self, path: Path, content: str) -> None:
        """Write ``content`` to ``path`` atomically, refusing swapped links.

        On POSIX every directory component from ``skills/`` down is opened
        with ``O_DIRECTORY|O_NOFOLLOW``, missing ones created with
        ``mkdirat``; the tmp file is created ``O_CREAT|O_EXCL`` via the
        parent dir fd (a planted tmp symlink is unlinked, never followed)
        and renamed with a dir-fd-relative ``os.replace``. Any component
        that is a link, or vanishes or stops being a directory mid-write,
        raises :class:`SkillError` and nothing is written outside the tree.
        """
        if os.name == "nt":
            parts = path.relative_to(self.skills_dir).parts
            name = parts[1] if parts[0] == HISTORY_DIRNAME else parts[0]
            self._safe_atomic_write_windows(path, content, name)
            return
        o_dir = getattr(os, "O_DIRECTORY", None)
        o_nofollow = getattr(os, "O_NOFOLLOW", None)
        if o_dir is None or o_nofollow is None:
            self._atomic_write(path, content)  # ancient POSIX: plain writer
            return
        data = content.encode("utf-8")
        try:
            rel = path.relative_to(self.skills_dir)
        except ValueError:
            raise SkillError(f"refusing {path}: outside the skills tree") from None
        parts = rel.parts
        if len(parts) < 2 or any(p in ("", ".", "..") for p in parts):
            raise SkillError(f"refusing {path}: bad skills-tree path")
        *dir_parts, filename = parts
        tmpname = filename + ".tmp"
        dir_flags = os.O_RDONLY | o_dir | o_nofollow
        with ExitStack() as stack:
            parent_fd = self._open_skills_root(dir_flags, path)
            stack.callback(os.close, parent_fd)
            for comp in dir_parts:
                try:
                    os.mkdir(comp, dir_fd=parent_fd)
                except FileExistsError:
                    pass  # the open below validates what is there
                try:
                    fd = os.open(comp, dir_flags, dir_fd=parent_fd)
                except OSError as exc:
                    if exc.errno not in (errno.ELOOP, errno.ENOENT, errno.ENOTDIR):
                        raise
                    raise SkillError(
                        f"refusing {path}: {comp} is a symlink or was swapped "
                        "(not followed)"
                    ) from exc
                stack.callback(os.close, fd)
                parent_fd = fd
            try:
                os.unlink(tmpname, dir_fd=parent_fd)
            except FileNotFoundError:
                pass
            try:
                wfd = os.open(
                    tmpname,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                    0o666,
                    dir_fd=parent_fd,
                )
            except FileExistsError as exc:
                raise SkillError(
                    f"refusing {path}: tmp name reappeared (not followed)"
                ) from exc
            try:
                _write_all(wfd, data)
            finally:
                os.close(wfd)
            try:
                os.replace(tmpname, filename, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
            except OSError:
                try:
                    os.unlink(tmpname, dir_fd=parent_fd)
                except OSError:
                    pass
                raise

    def _open_skills_root(self, dir_flags: int, path: Path) -> int:
        """Open ``skills/`` without following a link, creating it if missing."""
        try:
            return os.open(self.skills_dir, dir_flags)
        except FileNotFoundError:
            pass
        except OSError as exc:
            if exc.errno not in (errno.ELOOP, errno.ENOTDIR):
                raise
            raise SkillError(
                f"refusing {path}: skills/ is a symlink or was swapped (not followed)"
            ) from exc
        os.makedirs(self.skills_dir, exist_ok=True)
        try:
            return os.open(self.skills_dir, dir_flags)
        except OSError as exc:
            if exc.errno not in (errno.ELOOP, errno.ENOENT, errno.ENOTDIR):
                raise
            raise SkillError(
                f"refusing {path}: skills/ is a symlink or was swapped (not followed)"
            ) from exc

    def _safe_atomic_write_windows(self, path: Path, content: str, name: str) -> None:
        """Write ``path`` via tmp+replace, then re-check for reparse points.

        Windows has no dirfd-relative atomic rename, so this is best-effort:
        the file is written, ``_guard`` re-checks the skill's locations, and
        when a reparse point appeared the write is rolled back (the previous
        bytes restored, or the new file removed) and :class:`SkillError` is
        raised. A swap landing exactly around the rename can still slip
        through, which the POSIX dirfd writer does not allow.
        """
        data = content.encode("utf-8")
        # Binary mode: a text-mode fd on Windows would turn "\n" into "\r\n".
        wflags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        # The POSIX writer creates missing components with mkdirat; here the
        # parents (e.g. a new skill's .history/<name>/) are created first and
        # the locations re-checked before any byte is written.
        path.parent.mkdir(parents=True, exist_ok=True)
        self._guard(name)
        tmp = path.with_name(path.name + ".tmp")
        backup: bytes | None = None
        try:
            if not _is_link(path) and path.is_file():
                backup = path.read_bytes()
        except OSError:
            backup = None
        try:
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass
            fd = os.open(tmp, wflags)
            try:
                _write_all(fd, data)
            finally:
                os.close(fd)
            os.replace(tmp, path)
        except OSError:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        try:
            self._guard(name)
        except SkillError as exc:
            restore_tmp = path.with_name(path.name + ".rollback.tmp")
            try:
                if backup is None:
                    try:
                        os.unlink(path)
                    except OSError:
                        pass
                else:
                    try:
                        os.unlink(restore_tmp)
                    except FileNotFoundError:
                        pass
                    rfd = os.open(restore_tmp, wflags)
                    try:
                        _write_all(rfd, backup)
                    finally:
                        os.close(rfd)
                    os.replace(restore_tmp, path)
            except OSError:
                pass  # rollback failed; the SkillError below still reports it
            finally:
                for residue in (tmp, restore_tmp):
                    try:
                        os.unlink(residue)
                    except OSError:
                        pass
            raise SkillError(
                f"rolled back {path}: reparse appeared after write "
                f"(best-effort): {exc}"
            ) from exc

    def _check_trigger_conflicts(self, skill: Skill) -> None:
        claimed = {t.strip().lower() for t in skill.triggers}
        claimed.discard("")
        if not claimed:
            return
        for summary in self.list_skills():
            if summary.name == skill.name or summary.error:
                continue
            for trigger in summary.triggers:
                if trigger.strip().lower() in claimed:
                    raise SkillError(
                        f"trigger {trigger!r} is already claimed by skill "
                        f"{summary.name!r}"
                    )

    def rollback(self, name: str, version: int) -> int:
        """Re-save an older version as a new version; history stays append-only."""
        old = self.load_version(name, version)
        if old.name != name:
            raise SkillError(f"skill {name!r} v{version} names {old.name!r}")
        return self.save(old)

    # --- enabled state (state dir, not frontmatter) ----------------------
    def _load_state(self) -> tuple[dict, str | None]:
        """The skills.json state plus a corruption description (None when fine).

        A missing file means "no toggles yet" (not corrupt). Anything else that
        stops the state from being established — a parse error, an unexpected
        shape, an unreadable file — fails closed: every skill reads as disabled
        until :meth:`set_enabled` quarantines the file aside.
        """
        try:
            text = self.state_path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return {}, None
        except (OSError, UnicodeDecodeError) as exc:
            return {}, f"corrupt skills.json: cannot be read: {exc}"
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            return {}, f"corrupt skills.json: invalid JSON: {exc}"
        if not isinstance(data, dict):
            return {}, "corrupt skills.json: top level must be an object"
        if not isinstance(data.get("disabled", {}), dict):
            return {}, "corrupt skills.json: 'disabled' must be an object"
        return data, None

    def state_error(self) -> str | None:
        """Why the enabled-state file cannot be trusted, or None when it can."""
        with exclusive_lock(self.state_path.with_suffix(".lock")):
            return self._load_state()[1]

    def has_been_enabled(self, name: str) -> bool:
        with exclusive_lock(self.state_path.with_suffix(".lock")):
            state, error = self._load_state()
        if error:
            return False
        seen = state.get("ever_enabled", [])
        return (isinstance(seen, list) and name in seen) or self.is_enabled(name)

    def is_enabled(self, name: str) -> bool:
        """Skills are enabled once approved, so unknown names default to enabled.

        A corrupt state file disables every skill until it is quarantined.
        """
        with exclusive_lock(self.state_path.with_suffix(".lock")):
            state, error = self._load_state()
        if error is not None:
            return False
        disabled = state.get("disabled", {})
        if not isinstance(disabled, dict):
            return False  # unreachable (_load_state rejects it); fail closed anyway
        return not disabled.get(name, False)

    def _quarantine_state(self) -> None:
        """Move a corrupt skills.json aside; never silently overwrite it.

        Must be called holding the state lock.
        """
        stamp = time.strftime("%Y%m%dT%H%M%S")
        target = self.state_path.with_name(f"{STATE_FILENAME}.corrupt-{stamp}")
        counter = 0
        while target.exists():
            counter += 1
            target = self.state_path.with_name(
                f"{STATE_FILENAME}.corrupt-{stamp}-{counter}"
            )
        try:
            os.replace(self.state_path, target)
        except FileNotFoundError:
            pass  # removed under us; nothing left to quarantine

    def set_enabled(self, name: str, enabled: bool, *, version: int | None = None) -> None:
        if not self.skill_path(name).is_file():
            raise SkillNotFound(f"no such skill: {name!r}")
        if enabled:
            # Serialize the version check and activation with source publication.
            # A save disables its new version while holding this same lock.
            with exclusive_lock(self.skills_dir / ".lock"):
                skill = self.load(name)  # re-runs S1 checks on stored source and manifest
                if version is not None and (type(version) is not int or skill.version != version):
                    raise SkillError("tool changed since review; review the current version")
                self._set_enabled_state(name, True)
            return
        self._set_enabled_state(name, False)

    def _set_enabled_state(self, name: str, enabled: bool) -> None:
        with exclusive_lock(self.state_path.with_suffix(".lock")):
            state, error = self._load_state()
            if error is not None:
                self._quarantine_state()
                state = {}
            disabled = state.get("disabled", {})
            if not isinstance(disabled, dict):
                disabled = {}
            if enabled:
                disabled.pop(name, None)
                seen = state.get("ever_enabled", [])
                state["ever_enabled"] = sorted(set(seen if isinstance(seen, list) else []) | {name})
            else:
                disabled[name] = True
            state["disabled"] = disabled
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.state_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
            os.replace(tmp, self.state_path)


def _employee_mode(settings) -> bool:
    return getattr(getattr(settings, "employee", None), "enabled", False) is True


ROLE_PACK_READ_ONLY = "an employee's playbooks come from its signed role pack and can't be changed here"


class RolePackSkillStore(SkillStore):
    """The skill store an employee gets: its verified role pack's playbooks, read-only, always enabled.

    The pack is the one the employee's signed hire names, read from the owner's control folder,
    and is verified (signature, every file's SHA-256, layout, characters) when the store is made, and playbooks are served from that verified copy in memory, never re-read from disk.
    A pack that fails verification yields no playbooks at all; the pre-action checks refuse every
    action in that state anyway. Learned tools never exist here, and nothing can be saved, enabled,
    disabled, rolled back or forgotten.
    """

    def __init__(self, settings: Settings) -> None:
        super().__init__(settings)
        from ..employees.role_pack_runtime import employee_role_pack_dir, load_hired_role_pack
        from ..employees.role_pack_tree import RolePackError

        self._root = employee_role_pack_dir(settings) or Path(settings.state_dir) / "role-pack"
        self._playbooks: dict[str, Skill] = {}
        self._error: str | None = None
        try:
            pack = load_hired_role_pack(settings)
        except RolePackError as exc:
            self._error = f"role pack refused: {exc}"
        except Exception as exc:  # noqa: BLE001 - fail closed on anything unexpected
            self._error = f"role pack refused: {type(exc).__name__}"
        else:
            self._playbooks = dict(pack.playbooks)

    @property
    def skills_dir(self) -> Path:
        return self._root / "playbooks"

    @property
    def history_dir(self) -> Path:
        return self._root / HISTORY_DIRNAME

    def list_skills(self) -> list[SkillSummary]:
        return [self._summarize(self._playbooks[name]) for name in sorted(self._playbooks)]

    def load(self, name: str) -> Skill:
        import copy

        if not isinstance(name, str) or name not in self._playbooks:
            raise SkillNotFound(f"no such skill: {name!r}")
        return copy.deepcopy(self._playbooks[name])

    def is_enabled(self, name: str) -> bool:
        return name in self._playbooks

    def has_been_enabled(self, name: str) -> bool:
        return name in self._playbooks

    def state_error(self) -> str | None:
        return self._error

    def skill_path(self, name: str) -> Path:
        raise SkillError(ROLE_PACK_READ_ONLY)

    def load_version(self, name: str, version: int) -> Skill:
        raise SkillError(ROLE_PACK_READ_ONLY)

    def history(self, name: str) -> list[int]:
        raise SkillError(ROLE_PACK_READ_ONLY)

    def next_version(self, name: str) -> int:
        raise SkillError(ROLE_PACK_READ_ONLY)

    def validate_for_save(self, skill: Skill) -> None:
        raise SkillError(ROLE_PACK_READ_ONLY)

    def save(self, skill: Skill) -> int:
        raise SkillError(ROLE_PACK_READ_ONLY)

    def rollback(self, name: str, version: int) -> int:
        raise SkillError(ROLE_PACK_READ_ONLY)

    def set_enabled(self, name: str, enabled: bool, *, version: int | None = None) -> None:
        raise SkillError(ROLE_PACK_READ_ONLY)
