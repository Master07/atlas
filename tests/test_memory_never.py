"""Section 5 (rules 7, 8, 14): lines Atlas must never suggest again."""
from __future__ import annotations

import json
import time
from datetime import date

from fastapi.testclient import TestClient

from atlas.config import Settings
from atlas.memory_maintenance import HEADER, distill, prepare_proposal, propose_unattended
from atlas.providers.base import LLMResponse

NAME = "my-mac.tailscale123.ts.net"


class _IgnoresTheList:
    """A scripted model that is told the line and includes it anyway."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.messages: list[dict] = []

    def chat(self, messages: list[dict], tools: list) -> LLMResponse:
        self.messages = messages
        return LLMResponse(text=self.text, tool_calls=[])


def _settings(tmp_path):
    workspace = tmp_path / "ws"
    workspace.mkdir(exist_ok=True)
    return Settings(workspace=workspace, state_dir=tmp_path / "state")


def _note(settings: Settings, text: str) -> None:
    folder = settings.workspace / "memory"
    folder.mkdir(exist_ok=True)
    (folder / f"{date.today().isoformat()}.md").write_text(text, encoding="utf-8")


def _client(settings, monkeypatch):
    monkeypatch.setenv("ATLAS_WEB_TOKEN", "test-secret")
    from atlas.interfaces.web import build_app

    app = build_app(settings)
    client = TestClient(app, base_url="http://127.0.0.1:8765")
    return client, {"Authorization": "Bearer " + app.state.auth.token}


def _phone(settings):
    from atlas.phone.devices import PhoneStore, phone_db_path

    (settings.state_dir / "phone-manifest.json").write_text(json.dumps({
        "version": 1, "enabled": True, "private_name": NAME, "cockpit_port": 8765,
    }), encoding="utf-8")
    sid = PhoneStore(phone_db_path(settings)).create_session("Test phone", now=time.time())
    return {
        "Host": NAME,
        "Cookie": f"atlas_phone={sid}",
        "Origin": f"https://{NAME}",
        "Authorization": "",
    }


# Rule 7: the code removes a listed line even when the model writes it. Security guard.
def test_a_listed_line_is_dropped_and_a_longer_line_stays(tmp_path):
    from atlas.memory_never import add

    settings = _settings(tmp_path)
    settings.memory_file.write_text(
        HEADER + "\n- likes tea\n- likes tea and coffee\n", encoding="utf-8")
    add(settings, "likes tea")
    add(settings, "a passing habit")
    _note(settings, "mentions both")
    proposal = (
        HEADER + "\n- likes tea\n- likes tea and coffee\n"
        "- LIKES TEA\n- a passing habit\n- a new fact\n"
    )
    model = _IgnoresTheList(proposal)
    text = distill(model, settings, days=1)
    assert text is not None
    told = "\n".join(m["content"] for m in model.messages).casefold()
    assert "a passing habit" in told
    staged = propose_unattended(settings, prepare_proposal(text))
    saved = (settings.workspace / "MEMORY.proposed.md").read_text(encoding="utf-8")
    folded = saved.casefold()
    assert "likes tea and coffee" in folded
    assert "- likes tea" in folded
    assert "a new fact" in folded
    assert "a passing habit" not in folded
    assert staged


def test_writing_the_list_through_a_tool_is_refused(tmp_path):
    from atlas.safety.policy import decide
    from atlas.tools.base import get_tool

    settings = _settings(tmp_path)
    tool = get_tool("fs_write")
    assert tool is not None
    decision, _reason = decide(tool, {
        "path": str(settings.state_dir / "memory-never.json"),
        "content": "planted",
    }, settings)
    assert decision == "deny"
    assert not (settings.state_dir / "memory-never.json").exists()


def test_a_long_line_and_a_full_list_are_refused_quickly(tmp_path, fastest):
    from atlas.memory_never import NeverError, add, entries

    settings = _settings(tmp_path)
    for n in range(200):
        add(settings, f"line {n}")
    try:
        add(settings, "one more")
    except NeverError as exc:
        assert "list" in str(exc).lower()
        assert "_" not in str(exc)
    else:
        raise AssertionError("the 201st line was accepted")
    assert len(entries(settings)) == 200

    huge = "x" * (1024 * 1024)

    def refuse():
        try:
            add(settings, huge)
        except NeverError as exc:
            assert "long" in str(exc).lower()
            return
        raise AssertionError("a one megabyte line was accepted")

    assert fastest(refuse, tries=3) < 1.0
    assert len(entries(settings)) == 200


def test_never_and_remove_from_a_phone_change_nothing(tmp_path, monkeypatch):
    from atlas.memory_never import add, entries

    settings = _settings(tmp_path)
    settings.memory_file.write_text(HEADER + "\n", encoding="utf-8")
    _note(settings, "a note")
    proposal = HEADER + "\n- keep the window open\n"
    approval = propose_unattended(settings, prepare_proposal(proposal))
    client, auth = _client(settings, monkeypatch)
    phone = _phone(settings)
    refused = client.post(
        f"/api/approvals/{approval}", headers=phone, json={"decision": "never", "lines": ["keep the window open"]})
    assert refused.status_code == 403
    assert entries(settings) == []
    from atlas.job_approvals import get
    assert get(settings, approval)["status"] == "pending"

    added = client.post(
        f"/api/approvals/{approval}", headers=auth,
        json={"decision": "never", "lines": ["keep the window open"]})
    assert added.status_code == 200
    kept = entries(settings)
    assert [row["text"] for row in kept] == ["keep the window open"]
    assert get(settings, approval)["status"] == "deny"

    from atlas.interfaces.web_auth import _PHONE_FORBIDDEN_PREFIXES
    assert "/api/memory/never" in _PHONE_FORBIDDEN_PREFIXES
    gone = client.delete(f"/api/memory/never/{kept[0]['id']}", headers=phone)
    assert gone.status_code == 403
    assert [row["text"] for row in entries(settings)] == ["keep the window open"]
    removed = client.delete(f"/api/memory/never/{kept[0]['id']}", headers=auth)
    assert removed.status_code == 200
    assert entries(settings) == []


def test_a_secret_shaped_entry_is_masked_on_the_list(tmp_path, monkeypatch):
    from atlas.memory_never import add

    settings = _settings(tmp_path)
    secret = "sk-" + ("b" * 24)
    add(settings, secret)
    client, auth = _client(settings, monkeypatch)
    body = client.get("/api/memory/never", headers=auth).json()
    assert secret not in json.dumps(body)
    assert body["entries"][0]["id"]
