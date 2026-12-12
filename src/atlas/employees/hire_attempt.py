"""One hire attempt at a time, and a way back from an interrupted one (E7).

One job: make `atlas emp hire` safe to run twice at once and safe to retry after a crash.

- `hire_lock` holds an exclusive per-employee lock in the owner's own control folder for the whole
  attempt, so a second hire of the same employee is refused instead of interleaving with the first.
- `begin_attempt` writes `<employee control>/.hire-in-progress.json` (whole, flushed, renamed into place)
  before the attempt writes anything else, already naming what existed before it; `note_step` adds each
  step to its journal before the step is taken, and `published` once the hire can run; `finish_attempt`
  removes the marker as the attempt's last step.
- `recover_interrupted_hire` decides from that journal alone: a published hire is finished in place, an
  unknowable one is left for the owner, and otherwise only what the attempt wrote goes into its own
  `.interrupted-hire-<id>-<attempt>/` (kept, never deleted) and an older pack it moved aside is put back.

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


def begin_attempt(
    control_dir: Path,
    *,
    employee: str,
    employee_id: str,
    started_at: int,
    preexisting: list[str] | tuple[str, ...] = (),
) -> dict[str, Any]:
    """Record, durably, that an attempt to hire `employee_id` has started; returns the record.

    The first record already holds everything recovery needs to stay out of what isn't the attempt's:
    a random `attempt_id`, the attempt's own name for an older pack it may move aside
    (`pack_backup`), the control files that existed before it (`preexisting`), and an empty journal
    (`steps`) that `note_step` fills in before each step is taken.
    """
    control_dir = Path(control_dir)
    if not control_dir.exists():
        control_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(control_dir, 0o750)  # as provisioning makes it: owner, control group, nobody else
        _fsync_dir(control_dir.parent)
    if (control_dir / MARKER).exists() or (control_dir / MARKER).is_symlink():
        raise FileExistsError(f"{control_dir / MARKER} already exists; an earlier hire attempt is unfinished")
    attempt_id = uuid.uuid4().hex
    record = {"employee": employee, "employee_id": employee_id, "started_at": int(started_at),
              "attempt_id": attempt_id, "pack_backup": f".role-pack.leftover-{attempt_id}",
              "preexisting": sorted(preexisting), "steps": []}
    _write_marker(control_dir, record)
    return record


#: The journal, in order. `published` is written once the hire can run (its suspension state is in place).
STEPS = ("move_old_pack", "install_pack", "write_config", "sign_hire", "arm", "suspension", "published", "report")


def note_step(control_dir: Path, record: dict[str, Any], step: str) -> None:
    """Add `step` to the attempt's journal, durably, before the step is taken (`published`: after)."""
    if step not in STEPS:
        raise ValueError(f"unknown hire step {step!r}")
    record["steps"] = [*record.get("steps", []), step]
    _write_marker(Path(control_dir), record)


def finish_attempt(control_dir: Path) -> None:
    """The attempt finished (or was fully undone): remove the marker, durably."""
    try:
        (Path(control_dir) / MARKER).unlink()
    except FileNotFoundError:
        return
    _fsync_dir(Path(control_dir))


def read_attempt(control_dir: Path) -> dict[str, Any] | None:
    """The unfinished attempt's record, or None when there is none."""
    marker = Path(control_dir) / MARKER
    if marker.is_symlink():
        raise FileExistsError(f"{marker} is a link; refusing to trust it")
    try:
        data = json.loads(marker.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        raise FileExistsError(f"{marker} can't be read ({exc}); look at it before hiring again") from exc
    if not isinstance(data, dict) or not isinstance(data.get("employee_id"), str):
        raise FileExistsError(f"{marker} isn't a hire-attempt record; look at it before hiring again")
    return data


#: Each control file, and the step that writes it: recovery moves a file only if that step was recorded.
_CONTROL_FILES = {"config.toml": "write_config", "hire.json": "sign_hire", "decisions.jsonl": "sign_hire",
                  "suspension.json": "suspension", "provisioning-report.json": "report",
                  "provisioning-report.txt": "report"}


def discard(path: Path) -> bool:
    """Remove `path` whatever it is (folder, file or link); False when it couldn't be (it is then kept)."""
    try:
        if path.is_dir() and not path.is_symlink():
            shutil.rmtree(path)
        else:
            path.unlink()
    except FileNotFoundError:
        return True
    except OSError:
        return False
    return True


def _move_into(src: Path, archive: Path) -> bool:
    """Move `src` into `archive` under its own name; never overwrite something already archived."""
    if not (src.exists() or src.is_symlink()):
        return False
    dst = archive / src.name
    if dst.exists() or dst.is_symlink():
        raise FileExistsError(f"{dst} already exists; refusing to overwrite an archived file")
    os.replace(src, dst)
    return True


def recover_interrupted_hire(
    paths: dict[str, Path],
    *,
    employee: str,
    arm_state_for: Callable[[str], Path] | None = None,
) -> dict[str, Any] | None:
    """Deal with an unfinished attempt so a new hire can start; None when there was none.

    Decided from the attempt's own journal, never from the files that happen to be there:
    - `published` recorded: the hire can run, so it is finished in place (the older pack it replaced
      is removed, nothing else is touched) and the caller then refuses a second hire as usual.
    - `suspension` recorded but not `published`: it isn't knowable whether the hire can run, so
      nothing is touched and the owner is asked to look (FileExistsError).
    - otherwise: what the journal says the attempt wrote goes into its own
      `.interrupted-hire-<employee id>-<attempt id>/` (reopened if an earlier recovery stopped part-way;
      nothing archived is ever overwritten), an older pack it moved aside is put back, and its arming
      token and owner-side arm state go if it armed.
    A marker from before the journal existed is never acted on.
    """
    control_dir = paths["control_dir"]
    for tmp in control_dir.glob(f"{MARKER}.tmp-*") if control_dir.is_dir() else ():
        with contextlib.suppress(OSError):
            tmp.unlink()
    attempt = read_attempt(control_dir)
    if attempt is None:
        return None
    marker = control_dir / MARKER
    if attempt.get("employee") != employee:
        raise FileExistsError(f"{marker} is for {attempt.get('employee')!r}, not {employee!r}")
    steps = attempt.get("steps")
    if not isinstance(attempt.get("attempt_id"), str) or not isinstance(steps, list):
        raise FileExistsError(
            f"{marker} is from an older version of Atlas, so it can't be told which files that attempt wrote. "
            "If `atlas emp status` shows the employee hired and working, keep that hire and just delete the "
            "marker. Otherwise offboard the employee (or move its control files aside), delete the marker, "
            "and hire again."
        )
    from .signing import validate_safe_identifier

    emp_id = validate_safe_identifier(str(attempt["employee_id"]), "employee_id")
    attempt_id = validate_safe_identifier(str(attempt["attempt_id"]), "attempt_id")
    backup_name = str(attempt.get("pack_backup") or "")
    if not re.fullmatch(r"\.role-pack\.leftover-[0-9a-f]{32}", backup_name):
        raise FileExistsError(f"{marker} names an unexpected pack backup; look at it before hiring again")
    backup = control_dir / backup_name
    pack_dir = control_dir / "role-pack"

    if "published" in steps:
        kept = None if discard(backup) else str(backup)  # the older pack the finished hire replaced
        finish_attempt(control_dir)
        return {"employee_id": emp_id, "finished_in_place": True, "older_pack_kept_at": kept}
    if "suspension" in steps:
        raise FileExistsError(
            f"A hire of {employee!r} stopped while its suspension state was being written, so it isn't "
            f"known whether it can run. Check {control_dir / 'suspension.json'} and the owner's copy, then "
            f"delete {marker} and either keep that hire or offboard it."
        )

    preexisting = set(attempt.get("preexisting") or [])
    aside = control_dir / f".interrupted-hire-{emp_id}-{attempt_id}"
    moved: list[str] = []
    if not attempt.get("recovery_archived"):
        # Phase 1, archive: only files whose writing step was recorded and that weren't there before.
        aside.mkdir(mode=0o700, exist_ok=True)  # this attempt's own folder: reopened if recovery stopped
        moved = [name for name, step in _CONTROL_FILES.items()
                 if step in steps and name not in preexisting and _move_into(control_dir / name, aside)]
        if "install_pack" in steps and _move_into(pack_dir, aside):
            moved.append("role-pack")
        _fsync_dir(aside)
        _fsync_dir(control_dir)
        # From here a restart goes straight to phase 2: a pack put back below is never taken for the attempt's.
        attempt["recovery_archived"] = True
        _write_marker(control_dir, attempt)
    # Phase 2, restore and disarm.
    backup_present = backup.exists() or backup.is_symlink()
    if "move_old_pack" in steps and backup_present:
        if pack_dir.exists() or pack_dir.is_symlink():
            raise FileExistsError(f"{pack_dir} is in the way of putting the older pack back from {backup}")
        os.replace(backup, pack_dir)  # the pack that was there before the attempt
    if "arm" in steps and "token.json" not in preexisting:
        with contextlib.suppress(FileNotFoundError):
            (paths["armed_dir"] / "token.json").unlink()
        if arm_state_for is not None:
            with contextlib.suppress(FileNotFoundError):
                arm_state_for(emp_id).unlink()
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
