from __future__ import annotations

from datetime import date, timedelta
from pathlib import Path

from .config import Settings
from .providers.base import LLMClient

MAX_NOTES_CHARS = 20000
MAX_CURRENT_CHARS = 12000
HEADER = "# MEMORY.md — Long-Term Memory"


def recent_notes(workspace: Path, days: int = 7) -> str:
    memory_dir = Path(workspace) / "memory"
    chunks: list[str] = []
    for delta in range(max(1, days)):
        day = date.today() - timedelta(days=delta)
        path = memory_dir / f"{day.isoformat()}.md"
        if path.exists():
            chunks.append(f"## {day.isoformat()}\n{path.read_text(encoding='utf-8', errors='ignore')[:8000]}")
    return "\n\n".join(chunks)


def build_prompt(settings: Settings, notes: str) -> list[dict]:
    current = ""
    if settings.memory_file.exists():
        current = settings.memory_file.read_text(encoding="utf-8", errors="ignore")[:MAX_CURRENT_CHARS]
    system = (
        "You maintain the long-term memory file for a personal assistant. Merge durable facts, "
        "preferences, decisions, and recurring context from the recent daily notes into the "
        "existing memory. Keep it concise and organized under short headings. Never include "
        "secrets, credentials, tokens, or transient chatter. "
        f"Return ONLY the new file contents in Markdown, starting with '{HEADER}'."
    )
    user = (
        f"Existing memory:\n{current or '(empty)'}\n\n"
        f"Recent daily notes:\n{notes[:MAX_NOTES_CHARS]}"
    )
    return [
        {"role": "system", "content": system},
        {"role": "user", "content": user},
    ]


def distill(client: LLMClient, settings: Settings, days: int = 7) -> str | None:
    notes = recent_notes(settings.workspace, days)
    if not notes.strip():
        return None
    response = client.chat(build_prompt(settings, notes), [])
    text = (response.text or "").strip()
    return text or None


def save(settings: Settings, text: str) -> Path:
    path = settings.memory_file
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text.rstrip() + "\n", encoding="utf-8")
    return path
