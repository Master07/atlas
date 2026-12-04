"""Telegram and voice triggers: an exact phrase runs its skill directly."""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace

import atlas.tools  # noqa: F401  (registers tools)
from atlas.agent import Agent
from atlas.agent.session import SessionStore
from atlas.config import Settings, TelegramConfig
from atlas.interfaces.voice import respond
from atlas.providers.base import LLMResponse
from atlas.skills.model import build_skill
from atlas.skills.store import SkillStore
from atlas.tools import all_tools


class ScriptedClient:
    def __init__(self, script: list[LLMResponse]) -> None:
        self.script = list(script)
        self.index = 0
        self.seen: list = []

    def chat(self, messages, tools):
        self.seen.append(messages)
        response = self.script[self.index]
        self.index += 1
        return response


def _settings(tmp_path: Path) -> Settings:
    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    return Settings(
        workspace=ws,
        state_dir=tmp_path / "st",
        telegram=TelegramConfig(enabled=True, allow_users=[111]),
    )


def _used_skill(messages: list) -> bool:
    """Whether the model turn was handed a skill_use result (the skill ran)."""
    return any(
        m.get("role") == "tool" and m.get("name") == "skill_use" for m in messages
    )


def _save_standup(settings: Settings) -> None:
    SkillStore(settings).save(
        build_skill(
            "standup",
            "Prep the standup.",
            "Files: {{listing}}.",
            steps=[
                {
                    "tool": "fs_list",
                    "args": {"path": str(settings.workspace)},
                    "save_as": "listing",
                }
            ],
            allowed_tools=["fs_list"],
            triggers=["standup"],
        )
    )


# --- Telegram: drive the real on_message handler ----------------------------


class _FakeMessage:
    def __init__(self, text: str) -> None:
        self.text = text
        self.replies: list[str] = []

    async def reply_text(self, text: str) -> None:
        self.replies.append(text)


def _update(text: str, user_id: int | None = 111) -> SimpleNamespace:
    message = _FakeMessage(text)
    return SimpleNamespace(
        message=message,
        effective_message=message,
        effective_user=SimpleNamespace(id=user_id),
        effective_chat=SimpleNamespace(id=222),
    )


def _context() -> SimpleNamespace:
    return SimpleNamespace(bot=object(), args=[])


def _on_message(app):
    from telegram.ext import MessageHandler

    for handlers in app.handlers.values():
        for handler in handlers:
            if isinstance(handler, MessageHandler):
                return handler.callback
    raise AssertionError("no MessageHandler registered")


def _app(monkeypatch, settings: Settings, client: ScriptedClient):
    import atlas.interfaces.telegram as telegram

    monkeypatch.setattr(telegram, "get_secret", lambda *a, **k: "dummy-token")
    monkeypatch.setattr(telegram, "build_client", lambda *a, **k: client)
    return telegram.build_application(settings)


def test_telegram_trigger_runs_the_skill(tmp_path: Path, monkeypatch) -> None:
    settings = _settings(tmp_path)
    (settings.workspace / "note.txt").write_text("hi", encoding="utf-8")
    _save_standup(settings)
    client = ScriptedClient([LLMResponse(text="all good", tool_calls=[])])
    callback = _on_message(_app(monkeypatch, settings, client))
    update = _update("  StandUp  ")  # trimmed, case-insensitive

    asyncio.run(callback(update, _context()))

    assert update.message.replies == ["skill › standup\nall good"]
    # The model saw the skill_use result (with the step output), so the skill
    # really ran through run_triggered — not just a prefixed normal turn.
    first_turn = client.seen[0]
    assert any(
        m.get("role") == "tool" and m.get("name") == "skill_use" for m in first_turn
    )
    assert "note.txt" in str(first_turn)


def test_telegram_non_trigger_is_a_normal_run(tmp_path: Path, monkeypatch) -> None:
    settings = _settings(tmp_path)
    _save_standup(settings)
    client = ScriptedClient([LLMResponse(text="normal reply", tool_calls=[])])
    callback = _on_message(_app(monkeypatch, settings, client))
    update = _update("standup please")  # not an exact trigger

    asyncio.run(callback(update, _context()))

    assert update.message.replies == ["normal reply"]
    assert not _used_skill(client.seen[0])


def test_telegram_disabled_skill_falls_through(tmp_path: Path, monkeypatch) -> None:
    settings = _settings(tmp_path)
    _save_standup(settings)
    SkillStore(settings).set_enabled("standup", False)
    client = ScriptedClient([LLMResponse(text="normal reply", tool_calls=[])])
    callback = _on_message(_app(monkeypatch, settings, client))
    update = _update("standup")

    asyncio.run(callback(update, _context()))

    assert update.message.replies == ["normal reply"]
    assert not _used_skill(client.seen[0])


def test_telegram_unauthorized_user_runs_nothing(
    tmp_path: Path, monkeypatch
) -> None:
    settings = _settings(tmp_path)
    _save_standup(settings)
    client = ScriptedClient([LLMResponse(text="must not happen", tool_calls=[])])
    callback = _on_message(_app(monkeypatch, settings, client))
    update = _update("standup", user_id=999)

    asyncio.run(callback(update, _context()))

    assert update.message.replies == ["Not authorized."]
    assert client.seen == [] and client.index == 0


# --- R3: edited and caption-only updates never run a turn -------------------


def test_telegram_edited_message_is_ignored(tmp_path: Path, monkeypatch) -> None:
    settings = _settings(tmp_path)
    _save_standup(settings)
    client = ScriptedClient([LLMResponse(text="must not run", tool_calls=[])])
    callback = _on_message(_app(monkeypatch, settings, client))
    message = _FakeMessage("standup")
    update = SimpleNamespace(
        message=None,  # an edited_message update has no .message
        effective_message=message,
        edited_message=message,
        effective_user=SimpleNamespace(id=111),
        effective_chat=SimpleNamespace(id=222),
    )

    asyncio.run(callback(update, _context()))  # must not raise

    assert message.replies == []
    assert client.seen == []


def test_telegram_caption_only_photo_is_ignored(
    tmp_path: Path, monkeypatch
) -> None:
    settings = _settings(tmp_path)
    _save_standup(settings)
    client = ScriptedClient([LLMResponse(text="must not run", tool_calls=[])])
    callback = _on_message(_app(monkeypatch, settings, client))
    message = _FakeMessage("")
    message.text = None  # a photo with only a caption: no text
    update = SimpleNamespace(
        message=message,
        effective_message=message,
        edited_message=None,
        effective_user=SimpleNamespace(id=111),
        effective_chat=SimpleNamespace(id=222),
    )

    asyncio.run(callback(update, _context()))

    assert message.replies == []
    assert client.seen == []


def test_telegram_normal_message_still_runs(tmp_path: Path, monkeypatch) -> None:
    settings = _settings(tmp_path)
    _save_standup(settings)
    client = ScriptedClient([LLMResponse(text="all good", tool_calls=[])])
    callback = _on_message(_app(monkeypatch, settings, client))
    update = _update("standup")

    asyncio.run(callback(update, _context()))

    assert update.message.replies == ["skill › standup\nall good"]


# --- voice ------------------------------------------------------------------


def _voice_agent(tmp_path: Path, settings: Settings, client: ScriptedClient) -> Agent:
    agent = Agent(
        client,
        settings,
        SessionStore(settings.db_path),
        all_tools(),
        echo=lambda _s: None,
        confirm_fn=lambda _q: True,
    )
    agent.new_session()
    return agent


def test_voice_trigger_runs_the_skill(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    (settings.workspace / "note.txt").write_text("hi", encoding="utf-8")
    _save_standup(settings)
    client = ScriptedClient([LLMResponse(text="all good", tool_calls=[])])
    agent = _voice_agent(tmp_path, settings, client)

    assert respond(agent, settings, "standup") == "all good"
    assert any(
        m.get("role") == "tool" and m.get("name") == "skill_use"
        for m in agent.messages
    )
    assert "note.txt" in str(client.seen[0])


def test_voice_non_trigger_is_a_normal_run(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    _save_standup(settings)
    client = ScriptedClient([LLMResponse(text="normal reply", tool_calls=[])])
    agent = _voice_agent(tmp_path, settings, client)

    assert respond(agent, settings, "standup please") == "normal reply"
    assert not _used_skill(client.seen[0])


def test_voice_disabled_skill_falls_through(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    _save_standup(settings)
    SkillStore(settings).set_enabled("standup", False)
    client = ScriptedClient([LLMResponse(text="normal reply", tool_calls=[])])
    agent = _voice_agent(tmp_path, settings, client)

    assert respond(agent, settings, "standup") == "normal reply"
    assert not _used_skill(client.seen[0])


# --- voice: wake word is removed before matching (R1) -----------------------


def test_voice_wake_word_is_stripped_before_matching(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    settings.voice.wake_word = "atlas"
    (settings.workspace / "note.txt").write_text("hi", encoding="utf-8")
    _save_standup(settings)
    client = ScriptedClient([LLMResponse(text="all good", tool_calls=[])])
    agent = _voice_agent(tmp_path, settings, client)

    assert respond(agent, settings, "Atlas, standup") == "all good"
    assert any(
        m.get("role") == "tool" and m.get("name") == "skill_use"
        for m in agent.messages
    )


def test_voice_wake_word_plus_extra_text_is_a_normal_turn(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    settings.voice.wake_word = "atlas"
    _save_standup(settings)
    client = ScriptedClient([LLMResponse(text="normal reply", tool_calls=[])])
    agent = _voice_agent(tmp_path, settings, client)

    assert respond(agent, settings, "atlas standup please") == "normal reply"
    assert not _used_skill(client.seen[0])


def test_voice_without_wake_word_is_ignored(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    settings.voice.wake_word = "atlas"
    _save_standup(settings)
    client = ScriptedClient([LLMResponse(text="must not run", tool_calls=[])])
    agent = _voice_agent(tmp_path, settings, client)

    assert respond(agent, settings, "standup") == ""
    assert client.seen == []


def test_voice_only_the_wake_word_does_nothing(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    settings.voice.wake_word = "atlas"
    _save_standup(settings)
    client = ScriptedClient([LLMResponse(text="must not run", tool_calls=[])])
    agent = _voice_agent(tmp_path, settings, client)

    assert respond(agent, settings, "Atlas") == ""
    assert client.seen == []


def test_voice_empty_wake_word_is_unchanged(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    (settings.workspace / "note.txt").write_text("hi", encoding="utf-8")
    _save_standup(settings)
    client = ScriptedClient([LLMResponse(text="all good", tool_calls=[])])
    agent = _voice_agent(tmp_path, settings, client)

    assert respond(agent, settings, "standup") == "all good"
    assert any(
        m.get("role") == "tool" and m.get("name") == "skill_use"
        for m in agent.messages
    )


def test_voice_loop_speaks_the_triggered_reply(tmp_path: Path, monkeypatch) -> None:
    """End to end with mocked transcription: no audio, no network."""
    import atlas.interfaces.voice as voice

    settings = _settings(tmp_path)
    (settings.workspace / "note.txt").write_text("hi", encoding="utf-8")
    _save_standup(settings)
    client = ScriptedClient([LLMResponse(text="all good", tool_calls=[])])
    monkeypatch.setattr(voice, "check_voice", lambda settings: None)
    monkeypatch.setattr(voice, "build_client", lambda *a, **k: client)
    monkeypatch.setattr(
        voice, "record_until_silence", lambda path, *a: Path(path).write_bytes(b"wav")
    )
    monkeypatch.setattr(voice, "transcribe_file", lambda path, model, **_: "standup")
    spoken: list[str] = []
    monkeypatch.setattr(voice, "speak_text", lambda text, *a, **k: spoken.append(text))
    inputs = iter(["", EOFError()])

    def fake_input(prompt: str = "") -> str:
        value = next(inputs)
        if isinstance(value, Exception):
            raise value
        return value

    monkeypatch.setattr("builtins.input", fake_input)

    voice.run_voice(settings)

    assert spoken == ["all good"]
    assert "note.txt" in str(client.seen[0])  # the skill ran before the reply
