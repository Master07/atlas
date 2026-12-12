"""One hire attempt at a time, and a way back from an interrupted one (E7).

One job: make `atlas emp hire` safe to run twice at once and safe to retry after a crash.

- `hire_lock` holds an exclusive per-employee lock in the owner's own control folder for the whole
  attempt, so a second hire of the same employee is refused instead of interleaving with the first.
- `begin_attempt` writes `<employee control>/.hire-in-progress.json` (whole, flushed, renamed into place)
  before the attempt writes anything else; `note_step` records a step before it is taken (moving an
  older pack aside); `finish_attempt` removes the marker as the attempt's last step.
- `recover_interrupted_hire` finishes in place an attempt that already produced a runnable hire, and
  otherwise moves the attempt's files into its own `.interrupted-hire-<id>-<attempt>/` (kept, never
  deleted), puts back an older pack the attempt moved aside, and removes owner-side state signed for it.

What this module must never do: touch the files of a hire that finished (no marker), or delete what
an interrupted attempt wrote instead of keeping it aside.
"""
from __future__ import annotations

import contextlib
import json
import re
import os
import shutil
import uuid
from pathlib import Path
from typing import Any, Callable, Iterator

MARKER = ".hire-in-progress.json"


def _fsync_dir(path: Path) -> None:
    if os.name == "nt":
        return
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@contextlib.contextmanager
def hire_lock(owner_control: Path, employee: str) -> Iterator[None]:
    """Exclusive lock on `<owner control>/locks/hire-<employee>.lock`; refuses at once if it is held."""
    try:
        import fcntl
    except ImportError as exc:  # employees run on macOS and Linux only; never hire without the lock
        raise OSError("Hiring an employee needs macOS or Linux (no file locking here)") from exc
    locks = Path(owner_control) / "locks"
    locks.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(locks / f"hire-{employee}.lock", os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise FileExistsError(f"Another hire of {employee!r} is running; try again when it has finished") from exc
        yield
    finally:
        os.close(fd)


def _write_marker(control_dir: Path, data: dict[str, Any]) -> None:
    """Replace the marker in one step: written in full to a temporary file, flushed, then renamed, so a
    crash leaves the old marker or the new one, never a torn one."""
    marker = control_dir / MARKER
    tmp = control_dir / f"{MARKER}.tmp-{os.getpid()}"
    with contextlib.suppress(FileNotFoundError):
        tmp.unlink()
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        os.write(fd, json.dumps(data, sort_keys=True).encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, marker)
    _fsync_dir(control_dir)


def begin_attempt(control_dir: Path, *, employee: str, employee_id: str, started_at: int) -> dict[str, Any]:
    """Record, durably, that an attempt to hire `employee_id` has started; returns the record.

    Each attempt gets its own random `attempt_id`, so two attempts in the same second (same employee
    id) never share an archive folder.
    """
    control_dir = Path(control_dir)
    if not control_dir.exists():
        control_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(control_dir, 0o750)  # as provisioning makes it: owner, control group, nobody else
        _fsync_dir(control_dir.parent)
    if (control_dir / MARKER).exists() or (control_dir / MARKER).is_symlink():
        raise FileExistsError(f"{control_dir / MARKER} already exists; an earlier hire attempt is unfinished")
    record = {"employee": employee, "employee_id": employee_id, "started_at": int(started_at),
              "attempt_id": uuid.uuid4().hex}
    _write_marker(control_dir, record)
    return record


def note_step(control_dir: Path, record: dict[str, Any], **fields: Any) -> None:
    """Add to the attempt's record, durably, before the step it describes is taken."""
    record.update(fields)
    _write_marker(Path(control_dir), record)


def finish_attempt(control_dir: Path) -> None:
    """The attempt finished (or was fully undone): remove the marker, durably."""
    try:
        (Path(control_dir) / MARKER).unlink()
    except FileNotFoundError:
        return
    _fsync_dir(Path(control_dir))


def read_attempt(control_dir: Path) -> dict[str, Any] | None:
    """The interrupted attempt's record, or None when no attempt is unfinished."""
    marker = Path(control_dir) / MARKER
    if marker.is_symlink():
        raise FileExistsError(f"{marker} is a link; refusing to trust it")
    try:
        data = json.loads(marker.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        raise FileExistsError(f"{marker} can't be read ({exc}); look at it before hiring again") from exc
    if (not isinstance(data, dict) or not isinstance(data.get("employee_id"), str)
            or not isinstance(data.get("attempt_id"), str)):
        raise FileExistsError(f"{marker} isn't a hire-attempt record; look at it before hiring again")
    return data


_CONTROL_FILES = ("config.toml", "hire.json", "decisions.jsonl", "suspension.json",
                  "provisioning-report.json", "provisioning-report.txt")


def recover_interrupted_hire(
    paths: dict[str, Path],
    *,
    employee: str,
    is_published: Callable[[str], bool],
    owner_state_for: Callable[[str], tuple[Path, ...]] = lambda _emp_id: (),
) -> dict[str, Any] | None:
    """Deal with an unfinished attempt so a new hire can start; None when there was none.

    - If the attempt got as far as a hire that can run (`is_published(employee id)`), it is finished
      in place: the marker goes, nothing is moved, and the caller then refuses a second hire as usual.
    - Otherwise its control files go into a new `.interrupted-hire-<employee id>-<attempt id>/`, with the
      role pack only if the attempt installed it (an older pack it moved aside is put back), its
      arming token is removed, and `owner_state_for(employee id)` (owner-side files signed only for
      that attempt's id) is deleted.
    """
    control_dir = paths["control_dir"]
    for tmp in control_dir.glob(f"{MARKER}.tmp-*") if control_dir.is_dir() else ():
        with contextlib.suppress(OSError):
            tmp.unlink()
    attempt = read_attempt(control_dir)
    if attempt is None:
        return None
    if attempt.get("employee") != employee:
        raise FileExistsError(f"{control_dir / MARKER} is for {attempt.get('employee')!r}, not {employee!r}")
    from .signing import validate_safe_identifier

    emp_id = validate_safe_identifier(str(attempt["employee_id"]), "employee_id")
    attempt_id = validate_safe_identifier(str(attempt["attempt_id"]), "attempt_id")
    backup_name = attempt.get("pack_backup")
    if backup_name is not None and not re.fullmatch(r"\.role-pack\.leftover-[0-9]+", str(backup_name)):
        raise FileExistsError(f"{control_dir / MARKER} names an unexpected pack backup; look at it before hiring again")
    backup = control_dir / str(backup_name) if backup_name else None
    pack_dir = control_dir / "role-pack"

    if is_published(emp_id):
        if backup is not None and (backup.exists() or backup.is_symlink()):
            shutil.rmtree(backup, ignore_errors=True)  # the old pack the finished hire replaced
        finish_attempt(control_dir)
        return {"employee_id": emp_id, "finished_in_place": True}

    aside = control_dir / f".interrupted-hire-{emp_id}-{attempt_id}"
    aside.mkdir(mode=0o700)  # never an existing folder: nothing in an earlier archive is overwritten
    moved: list[str] = []
    for name in _CONTROL_FILES:
        src = control_dir / name
        if src.exists() or src.is_symlink():
            os.replace(src, aside / name)
            moved.append(name)
    backup_present = backup is not None and (backup.exists() or backup.is_symlink())
    if backup_present or backup is None:
        # With no older pack, or with it safely moved aside, whatever is at role-pack/ is this attempt's.
        if pack_dir.exists() or pack_dir.is_symlink():
            os.replace(pack_dir, aside / "role-pack")
            moved.append("role-pack")
        if backup_present:
            os.replace(backup, pack_dir)  # the pack that was there before the attempt
    # else: the attempt recorded a backup but never made it, so role-pack/ is still the older pack.
    token = paths["armed_dir"] / "token.json"
    with contextlib.suppress(FileNotFoundError):
        token.unlink()
    for path in owner_state_for(emp_id):
        with contextlib.suppress(FileNotFoundError):
            Path(path).unlink()
    _fsync_dir(aside)
    _fsync_dir(control_dir)
    finish_attempt(control_dir)
    return {"employee_id": emp_id, "kept_in": str(aside), "moved": moved}


def remove_tree_or_move_aside(path: Path, aside: Path) -> None:
    """Delete a folder; if that fails part-way, move what is left to `aside` so the name is free."""
    try:
        shutil.rmtree(path)
    except FileNotFoundError:
        return
    except OSError:
        os.replace(path, aside)
