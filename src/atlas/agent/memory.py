from __future__ import annotations

from datetime import date
from pathlib import Path

MAX_MEMORY_CHARS = 8000


def _read_if_exists(path: Path, limit: int) -> str:
    if not path.exists():
        return ""
    return path.read_text(encoding="utf-8", errors="ignore")[:limit]


def load_persona(workspace: Path, max_chars: int = 6000) -> str:
    parts = []
    for name in ("SOUL.md", "IDENTITY.md", "USER.md"):
        text = _read_if_exists(workspace / name, max_chars)
        if text.strip():
            parts.append(f"<!-- {name} -->\n{text.strip()}")
    return "\n\n".join(parts)


def load_memory(workspace: Path, max_chars: int = MAX_MEMORY_CHARS, note_chars: int = 4000, note_days: int = 2) -> str:
    parts = []
    long_term = _read_if_exists(workspace / "MEMORY.md", max_chars)
    if long_term.strip():
        parts.append("# Long-term memory\n" + long_term.strip())

    today = date.today()
    for delta in range(note_days):
        day = today.fromordinal(today.toordinal() - delta)
        note = _read_if_exists(workspace / "memory" / f"{day.isoformat()}.md", note_chars)
        if note.strip():
            parts.append(f"# Notes {day.isoformat()}\n" + note.strip())
    return "\n\n".join(parts)


def append_note(workspace: Path, text: str) -> Path:
    memory_dir = workspace / "memory"
    memory_dir.mkdir(parents=True, exist_ok=True)
    path = memory_dir / f"{date.today().isoformat()}.md"
    with path.open("a", encoding="utf-8") as fh:
        from ..providers.errors import redact_secrets

        fh.write(redact_secrets(text).rstrip() + "\n")
    return path
