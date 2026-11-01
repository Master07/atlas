from __future__ import annotations

from datetime import date
from pathlib import Path

from atlas.config import Settings
from atlas.memory_maintenance import build_prompt, distill, recent_notes, save
from atlas.providers.base import LLMResponse


class _FakeClient:
    def __init__(self, text: str) -> None:
        self.text = text
        self.calls: list[tuple[list[dict], list]] = []

    def chat(self, messages: list[dict], tools: list) -> LLMResponse:
        self.calls.append((messages, tools))
        return LLMResponse(text=self.text, tool_calls=[])


def test_recent_notes_reads_today(tmp_path: Path) -> None:
    (tmp_path / "memory").mkdir()
    (tmp_path / "memory" / f"{date.today().isoformat()}.md").write_text("- did a thing")
    notes = recent_notes(tmp_path, days=1)
    assert "did a thing" in notes


def test_build_prompt_includes_notes_and_no_secrets_rule(tmp_path: Path) -> None:
    settings = Settings(workspace=tmp_path)
    messages = build_prompt(settings, "NOTE")
    joined = "\n".join(m["content"] for m in messages)
    assert "NOTE" in joined
    assert "secrets" in joined.lower()


def test_distill_returns_none_without_notes(tmp_path: Path) -> None:
    settings = Settings(workspace=tmp_path)
    assert distill(_FakeClient("x"), settings, days=1) is None


def test_distill_returns_model_text_and_uses_no_tools(tmp_path: Path) -> None:
    (tmp_path / "memory").mkdir()
    (tmp_path / "memory" / f"{date.today().isoformat()}.md").write_text("- fact")
    settings = Settings(workspace=tmp_path)
    client = _FakeClient("# MEMORY.md — Long-Term Memory\n- fact")
    text = distill(client, settings, days=1)
    assert text is not None and text.startswith("# MEMORY.md")
    assert client.calls[0][1] == []  # no tools passed


def test_save_writes_memory_file(tmp_path: Path) -> None:
    settings = Settings(workspace=tmp_path)
    path = save(settings, "hello")
    assert path == tmp_path / "MEMORY.md"
    assert path.read_text() == "hello\n"
