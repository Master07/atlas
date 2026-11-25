"""R6: maintain-memory never writes model output without human approval."""

from __future__ import annotations

import asyncio
from datetime import date
from pathlib import Path
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

import atlas.tools  # noqa: F401  (registers tools)
from atlas import cli
from atlas.config import Settings, TelegramConfig
from atlas.job_approvals import get as get_approval
from atlas.job_approvals import list_pending, request
from atlas.memory_maintenance import (
    HEADER,
    MAX_PROPOSAL_BYTES,
    MemoryProposalError,
    prepare_proposal,
)
from atlas.providers.base import LLMResponse
from atlas.safety.policy import decide
from atlas.tools import get_tool


class _FakeClient:
    def __init__(self, text: str) -> None:
        self.text = text

    def chat(self, messages: list[dict], tools: list) -> LLMResponse:
        return LLMResponse(text=self.text, tool_calls=[])


def _isolate(monkeypatch, tmp_path: Path) -> tuple[Path, Path]:
    home = tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("APPDATA", str(home / "appdata"))
    monkeypatch.setenv("LOCALAPPDATA", str(home / "localappdata"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    monkeypatch.setenv("XDG_STATE_HOME", str(home / ".local" / "state"))
    monkeypatch.setenv("XDG_DATA_HOME", str(home / ".local" / "share"))
    ws, st = tmp_path / "ws", tmp_path / "st"
    config = tmp_path / "config.toml"
    config.write_text(
        f'workspace = "{ws.as_posix()}"\nstate_dir = "{st.as_posix()}"\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("ATLAS_CONFIG", str(config))
    return ws, st


def _seed_notes(ws: Path) -> None:
    (ws / "memory").mkdir(parents=True, exist_ok=True)
    (ws / "memory" / f"{date.today().isoformat()}.md").write_text(
        "- distilled fact", encoding="utf-8"
    )


PROPOSAL = f"{HEADER}\n- distilled fact\n"


def _run_maintain(monkeypatch, args: list[str], text: str, input: str = ""):
    monkeypatch.setattr(cli, "build_client", lambda *a, **k: _FakeClient(text))
    return CliRunner().invoke(cli.app, ["maintain-memory", *args], input=input)


# --- validation: bad proposals save nothing ---------------------------------


def test_bad_header_rejected() -> None:
    with pytest.raises(MemoryProposalError) as excinfo:
        prepare_proposal("# Something else\n- fact\n")
    assert "header" in str(excinfo.value)


def test_oversized_proposal_rejected() -> None:
    with pytest.raises(MemoryProposalError) as excinfo:
        prepare_proposal(HEADER + "\n" + "x" * MAX_PROPOSAL_BYTES + "\n")
    assert "64 KB" in str(excinfo.value)


@pytest.mark.parametrize("bad", ["\x00", "\x07", "\x1b", "\u200b", "\r", "\x7f"])
def test_control_characters_rejected(bad: str) -> None:
    with pytest.raises(MemoryProposalError) as excinfo:
        prepare_proposal(f"{HEADER}\n- fa{bad}ct\n")
    assert "control" in str(excinfo.value)


@pytest.mark.parametrize("ok", ["line one\nline two", "a\tb"])
def test_newline_and_tab_allowed(ok: str) -> None:
    assert prepare_proposal(f"{HEADER}\n{ok}\n").startswith(HEADER)


def test_empty_proposal_rejected() -> None:
    for text in ("", "   \n\t "):
        with pytest.raises(MemoryProposalError) as excinfo:
            prepare_proposal(text)
        assert "empty" in str(excinfo.value)


def test_cli_invalid_proposal_exits_1_and_writes_nothing(
    monkeypatch, tmp_path: Path
) -> None:
    ws, _st = _isolate(monkeypatch, tmp_path)
    ws.mkdir(parents=True, exist_ok=True)
    _seed_notes(ws)
    memory = ws / "MEMORY.md"
    memory.write_text("old\n", encoding="utf-8")
    result = _run_maintain(monkeypatch, [], "junk without a header")
    assert result.exit_code == 1, result.output
    assert "header" in result.output.lower()
    assert memory.read_text(encoding="utf-8") == "old\n"
    assert not (ws / "MEMORY.proposed.md").exists()


# --- interactive ------------------------------------------------------------


def test_interactive_n_leaves_memory_unchanged(monkeypatch, tmp_path: Path) -> None:
    ws, _st = _isolate(monkeypatch, tmp_path)
    ws.mkdir(parents=True, exist_ok=True)
    _seed_notes(ws)
    (ws / "MEMORY.md").write_text(f"{HEADER}\n- old\n", encoding="utf-8")
    result = _run_maintain(monkeypatch, [], PROPOSAL, input="n\n")
    assert result.exit_code == 0, result.output
    assert "- old" in result.output and "- distilled fact" in result.output
    assert (ws / "MEMORY.md").read_text(encoding="utf-8") == f"{HEADER}\n- old\n"


def test_interactive_y_writes(monkeypatch, tmp_path: Path) -> None:
    ws, _st = _isolate(monkeypatch, tmp_path)
    ws.mkdir(parents=True, exist_ok=True)
    _seed_notes(ws)
    (ws / "MEMORY.md").write_text(f"{HEADER}\n- old\n", encoding="utf-8")
    result = _run_maintain(monkeypatch, [], PROPOSAL, input="y\n")
    assert result.exit_code == 0, result.output
    assert (ws / "MEMORY.md").read_text(encoding="utf-8") == PROPOSAL


def test_interactive_default_is_no(monkeypatch, tmp_path: Path) -> None:
    ws, _st = _isolate(monkeypatch, tmp_path)
    ws.mkdir(parents=True, exist_ok=True)
    _seed_notes(ws)
    before = f"{HEADER}\n- old\n"
    (ws / "MEMORY.md").write_text(before, encoding="utf-8")
    result = _run_maintain(monkeypatch, [], PROPOSAL, input="\n")
    assert result.exit_code == 0, result.output
    assert (ws / "MEMORY.md").read_text(encoding="utf-8") == before


def test_yes_flag_skips_the_question(monkeypatch, tmp_path: Path) -> None:
    ws, _st = _isolate(monkeypatch, tmp_path)
    ws.mkdir(parents=True, exist_ok=True)
    _seed_notes(ws)
    (ws / "MEMORY.md").write_text(f"{HEADER}\n- old\n", encoding="utf-8")
    result = _run_maintain(monkeypatch, ["--yes"], PROPOSAL)
    assert result.exit_code == 0, result.output
    assert (ws / "MEMORY.md").read_text(encoding="utf-8") == PROPOSAL


def test_dry_run_writes_nothing(monkeypatch, tmp_path: Path) -> None:
    ws, _st = _isolate(monkeypatch, tmp_path)
    ws.mkdir(parents=True, exist_ok=True)
    _seed_notes(ws)
    before = f"{HEADER}\n- old\n"
    (ws / "MEMORY.md").write_text(before, encoding="utf-8")
    result = _run_maintain(monkeypatch, ["--dry-run"], PROPOSAL)
    assert result.exit_code == 0, result.output
    assert "- distilled fact" in result.output
    assert (ws / "MEMORY.md").read_text(encoding="utf-8") == before
    assert not (ws / "MEMORY.proposed.md").exists()


def test_unattended_dry_run_writes_and_queues_nothing(
    monkeypatch, tmp_path: Path
) -> None:
    from atlas.config import load_settings

    ws, _st = _isolate(monkeypatch, tmp_path)
    ws.mkdir(parents=True, exist_ok=True)
    _seed_notes(ws)
    before = f"{HEADER}\n- old\n"
    (ws / "MEMORY.md").write_text(before, encoding="utf-8")
    result = _run_maintain(monkeypatch, ["--unattended", "--dry-run"], PROPOSAL)
    assert result.exit_code == 0, result.output
    assert "- distilled fact" in result.output  # the diff is printed
    assert not (ws / "MEMORY.proposed.md").exists()  # nothing written
    assert list_pending(load_settings()) == []  # nothing queued
    assert (ws / "MEMORY.md").read_text(encoding="utf-8") == before


def test_identical_result_prints_no_changes(monkeypatch, tmp_path: Path) -> None:
    ws, _st = _isolate(monkeypatch, tmp_path)
    ws.mkdir(parents=True, exist_ok=True)
    _seed_notes(ws)
    (ws / "MEMORY.md").write_text(PROPOSAL, encoding="utf-8")
    result = _run_maintain(monkeypatch, [], PROPOSAL, input="y\n")
    assert result.exit_code == 0, result.output
    assert "no changes" in result.output.lower()


# --- unattended: proposal file + job approval --------------------------------


def _unattended(monkeypatch, tmp_path: Path, text: str = PROPOSAL):
    from atlas.config import load_settings

    ws, _st = _isolate(monkeypatch, tmp_path)
    ws.mkdir(parents=True, exist_ok=True)
    _seed_notes(ws)
    (ws / "MEMORY.md").write_text(f"{HEADER}\n- old\n", encoding="utf-8")
    result = _run_maintain(monkeypatch, ["--unattended"], text)
    assert result.exit_code == 0, result.output
    settings = load_settings()
    pending = list_pending(settings)
    assert len(pending) == 1
    return ws, settings, pending[0]


def test_unattended_writes_proposal_and_approval(monkeypatch, tmp_path: Path) -> None:
    import hashlib

    from atlas.memory_maintenance import proposal_diff

    ws, settings, record = _unattended(monkeypatch, tmp_path)
    current = f"{HEADER}\n- old\n"
    assert (ws / "MEMORY.proposed.md").read_text(encoding="utf-8") == PROPOSAL
    assert (ws / "MEMORY.md").read_text(encoding="utf-8") == current
    assert record["kind"] == "memory_proposal"
    # The approval preview is exactly the current-vs-proposal unified diff.
    assert record["preview"] == proposal_diff(current, PROPOSAL)
    assert record["proposal_sha256"] == hashlib.sha256(
        PROPOSAL.encode("utf-8")
    ).hexdigest()
    assert record["memory_sha256"] == hashlib.sha256(
        current.encode("utf-8")
    ).hexdigest()
    assert get_approval(settings, record["id"]) is not None


def test_approving_applies_the_proposal(monkeypatch, tmp_path: Path) -> None:
    ws, _settings, record = _unattended(monkeypatch, tmp_path)
    result = CliRunner().invoke(cli.app, ["approvals", "allow", record["id"]])
    assert result.exit_code == 0, result.output
    assert "MEMORY.md updated" in result.output
    assert (ws / "MEMORY.md").read_text(encoding="utf-8") == PROPOSAL
    assert not (ws / "MEMORY.proposed.md").exists()


def test_tampered_proposal_is_refused(monkeypatch, tmp_path: Path) -> None:
    ws, _settings, record = _unattended(monkeypatch, tmp_path)
    (ws / "MEMORY.proposed.md").write_text(
        f"{HEADER}\n- planted by attacker\n", encoding="utf-8"
    )
    result = CliRunner().invoke(cli.app, ["approvals", "allow", record["id"]])
    assert result.exit_code == 1, result.output
    assert "refusing" in result.output.lower()
    assert (ws / "MEMORY.md").read_text(encoding="utf-8") == f"{HEADER}\n- old\n"


def test_memory_changed_since_is_refused(monkeypatch, tmp_path: Path) -> None:
    ws, _settings, record = _unattended(monkeypatch, tmp_path)
    (ws / "MEMORY.md").write_text(f"{HEADER}\n- newer edit\n", encoding="utf-8")
    result = CliRunner().invoke(cli.app, ["approvals", "allow", record["id"]])
    assert result.exit_code == 1, result.output
    assert "MEMORY.md changed" in result.output
    assert (ws / "MEMORY.md").read_text(encoding="utf-8") == f"{HEADER}\n- newer edit\n"


def test_deny_removes_the_proposal(monkeypatch, tmp_path: Path) -> None:
    ws, _settings, record = _unattended(monkeypatch, tmp_path)
    result = CliRunner().invoke(cli.app, ["approvals", "deny", record["id"]])
    assert result.exit_code == 0, result.output
    assert "proposal discarded" in result.output
    assert not (ws / "MEMORY.proposed.md").exists()
    assert (ws / "MEMORY.md").read_text(encoding="utf-8") == f"{HEADER}\n- old\n"


def test_request_stores_extra_record_fields(tmp_path: Path) -> None:
    settings = Settings(workspace=tmp_path, state_dir=tmp_path / "st")
    approval_id = request(
        settings, "memory_apply", {}, "reason", 30, preview="diff", extra={"kind": "x"}
    )
    assert get_approval(settings, approval_id)["kind"] == "x"


# --- the proposal file is protected -----------------------------------------


def _protect_settings(tmp_path: Path) -> Settings:
    return Settings(workspace=tmp_path, state_dir=tmp_path / "state")


def test_fs_write_to_proposal_denied(tmp_path: Path) -> None:
    decision, reason = decide(
        get_tool("fs_write"),
        {"path": str(tmp_path / "MEMORY.proposed.md"), "content": "poison"},
        _protect_settings(tmp_path),
    )
    assert decision == "deny"
    assert "protected" in reason


def test_fs_move_and_delete_of_proposal_denied(tmp_path: Path) -> None:
    settings = _protect_settings(tmp_path)
    proposal = str(tmp_path / "MEMORY.proposed.md")
    decision, _ = decide(
        get_tool("fs_move"),
        {"src": str(tmp_path / "a.txt"), "dst": proposal},
        settings,
    )
    assert decision == "deny"
    decision, _ = decide(get_tool("fs_delete"), {"path": proposal}, settings)
    assert decision == "deny"


def test_shell_run_targeting_proposal_denied(tmp_path: Path) -> None:
    decision, reason = decide(
        get_tool("shell_run"),
        {"command": f"echo poison > {tmp_path / 'MEMORY.proposed.md'}"},
        _protect_settings(tmp_path),
    )
    assert decision == "deny"
    assert "protected" in reason


# --- Telegram settles memory approvals too ----------------------------------


class _FakeMessage:
    def __init__(self) -> None:
        self.replies: list[str] = []

    async def reply_text(self, text: str) -> None:
        self.replies.append(text)


def _telegram_settings(tmp_path: Path) -> Settings:
    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    return Settings(
        workspace=ws,
        state_dir=tmp_path / "st",
        telegram=TelegramConfig(enabled=True, allow_users=[111]),
    )


def _command_callback(app, name: str):
    from telegram.ext import CommandHandler

    for handlers in app.handlers.values():
        for handler in handlers:
            if isinstance(handler, CommandHandler) and name in handler.commands:
                return handler.callback
    raise AssertionError(f"no /{name} handler")


def _raise_proposal(settings: Settings) -> str:
    from atlas.memory_maintenance import propose_unattended

    (settings.workspace / "MEMORY.md").write_text(
        f"{HEADER}\n- old\n", encoding="utf-8"
    )
    return propose_unattended(settings, PROPOSAL)


def test_telegram_approve_applies_the_proposal(tmp_path: Path, monkeypatch) -> None:
    import atlas.interfaces.telegram as telegram

    settings = _telegram_settings(tmp_path)
    approval_id = _raise_proposal(settings)
    monkeypatch.setattr(telegram, "get_secret", lambda *a, **k: "dummy")
    app = telegram.build_application(settings)
    message = _FakeMessage()
    update = SimpleNamespace(
        message=message,
        effective_message=message,
        effective_user=SimpleNamespace(id=111),
        effective_chat=SimpleNamespace(id=222),
    )
    asyncio.run(
        _command_callback(app, "approve")(update, SimpleNamespace(args=[approval_id]))
    )
    assert message.replies == ["Approved."]
    assert (settings.workspace / "MEMORY.md").read_text(encoding="utf-8") == PROPOSAL


def test_telegram_approve_of_tampered_proposal_says_why(
    tmp_path: Path, monkeypatch
) -> None:
    import atlas.interfaces.telegram as telegram

    settings = _telegram_settings(tmp_path)
    approval_id = _raise_proposal(settings)
    (settings.workspace / "MEMORY.proposed.md").write_text(
        f"{HEADER}\n- planted\n", encoding="utf-8"
    )
    monkeypatch.setattr(telegram, "get_secret", lambda *a, **k: "dummy")
    app = telegram.build_application(settings)
    message = _FakeMessage()
    update = SimpleNamespace(
        message=message,
        effective_message=message,
        effective_user=SimpleNamespace(id=111),
        effective_chat=SimpleNamespace(id=222),
    )
    asyncio.run(
        _command_callback(app, "approve")(update, SimpleNamespace(args=[approval_id]))
    )
    assert len(message.replies) == 1
    assert "not applied" in message.replies[0]
    assert "refusing" in message.replies[0]
    assert (settings.workspace / "MEMORY.md").read_text(encoding="utf-8") == (
        f"{HEADER}\n- old\n"
    )
