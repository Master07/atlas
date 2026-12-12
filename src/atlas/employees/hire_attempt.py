"""One hire attempt at a time, and a way back from an interrupted one (E7).

One job: make `atlas emp hire` safe to run twice at once and safe to retry after a crash.

- `hire_lock` holds an exclusive per-employee lock in the owner's own control folder for the whole
  attempt, so a second hire of the same employee is refused instead of interleaving with the first.
- `begin_attempt` writes `<employee control>/.hire-in-progress.json` (flushed to disk) before the
  attempt writes anything else; `finish_attempt` removes it as the attempt's last step. A marker that
  is still there means an attempt stopped part-way.
- `recover_interrupted_hire` moves that attempt's files into `<employee control>/.interrupted-hire-<id>/`
  (kept for the owner to look at, never deleted) and removes the owner-side state signed for it, so
  the next hire can start clean.

What this module must never do: touch the files of a hire that finished (no marker), or delete what
an interrupted attempt wrote instead of keeping it aside.
"""
from __future__ import annotations

import contextlib
import json
import os
import shutil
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
    except ImportError:  # no employees on Windows; nothing to serialise against
        yield
        return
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


def begin_attempt(control_dir: Path, *, employee: str, employee_id: str, started_at: int) -> Path:
    """Record, durably, that an attempt to hire `employee_id` has started."""
    control_dir = Path(control_dir)
    if not control_dir.exists():
        control_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(control_dir, 0o750)  # as provisioning makes it: owner, control group, nobody else
    marker = control_dir / MARKER
    data = json.dumps({"employee": employee, "employee_id": employee_id, "started_at": int(started_at)})
    fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        os.write(fd, data.encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    _fsync_dir(control_dir)
    return marker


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
    if not isinstance(data, dict) or not isinstance(data.get("employee_id"), str):
        raise FileExistsError(f"{marker} isn't a hire-attempt record; look at it before hiring again")
    return data


def recover_interrupted_hire(
    paths: dict[str, Path],
    *,
    employee: str,
    owner_state_for: Callable[[str], tuple[Path, ...]] = lambda _emp_id: (),
) -> dict[str, Any] | None:
    """Put an interrupted attempt's files aside so a new hire can start; None when there was none.

    Moves the attempt's control files and role pack into `.interrupted-hire-<employee id>/`, removes
    its arming token, and deletes `owner_state_for(employee id)` (owner-side files signed only for
    that attempt's id).
    """
    control_dir = paths["control_dir"]
    attempt = read_attempt(control_dir)
    if attempt is None:
        return None
    if attempt.get("employee") != employee:
        raise FileExistsError(f"{control_dir / MARKER} is for {attempt.get('employee')!r}, not {employee!r}")
    from .signing import validate_safe_identifier

    emp_id = validate_safe_identifier(str(attempt["employee_id"]), "employee_id")
    aside = control_dir / f".interrupted-hire-{emp_id}"
    aside.mkdir(mode=0o700, exist_ok=True)
    moved: list[str] = []
    for name in ("config.toml", "hire.json", "decisions.jsonl", "suspension.json",
                 "provisioning-report.json", "provisioning-report.txt", "role-pack"):
        src = control_dir / name
        if src.exists() or src.is_symlink():
            os.replace(src, aside / name)
            moved.append(name)
    token = paths["armed_dir"] / "token.json"
    with contextlib.suppress(FileNotFoundError):
        token.unlink()
    for path in owner_state_for(emp_id):
        with contextlib.suppress(FileNotFoundError):
            Path(path).unlink()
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
