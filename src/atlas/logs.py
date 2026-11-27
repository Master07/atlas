from __future__ import annotations
from .providers.errors import redact_secrets

from pathlib import Path

DEFAULT_MAX_BYTES = 1_000_000


def append_log(path: Path, line: str, max_bytes: int = DEFAULT_MAX_BYTES) -> None:
    """Append a line, rotating the file to `<name>.1` once it reaches max_bytes."""
    path = Path(path)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists() and path.stat().st_size >= max_bytes:
            backup = path.with_name(path.name + ".1")
            try:
                backup.unlink()
            except FileNotFoundError:
                pass
            path.rename(backup)
        with path.open("a", encoding="utf-8") as fh:
            fh.write(redact_secrets(line).rstrip("\n") + "\n")
    except OSError:
        pass
