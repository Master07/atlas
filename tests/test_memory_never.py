"""Section 5 (rules 7, 8, 14): lines Atlas must never suggest again."""
from __future__ import annotations

import json
import threading
import time
from datetime import date

import pytest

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


def _never(settings, approval: str, indexes: list[int]) -> dict:
    """A never decision that names lines by their place in the suggestion."""
    from atlas.job_approvals import get

    record = get(settings, approval) or {}
    return {
        "decision": "never",
        "lines": [str(index) for index in indexes],
        "proposal_sha256": record.get("proposal_sha256", ""),
    }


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
        json=_never(settings, approval, [0]))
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


def test_two_adds_at_once_keep_both_lines(tmp_path, monkeypatch):
    import atlas.memory_never as never

    settings = _settings(tmp_path)
    started = threading.Event()
    release = threading.Event()
    real = never.entries

    def slow(target):
        rows = real(target)
        if not started.is_set():
            started.set()
            assert release.wait(2)
        return rows

    monkeypatch.setattr(never, "entries", slow)
    errors: list[BaseException] = []

    def add_one(text: str) -> None:
        try:
            never.add(settings, text)
        except BaseException as exc:  # noqa: BLE001 - the thread must report it
            errors.append(exc)

    first = threading.Thread(target=add_one, args=("alpha",))
    second = threading.Thread(target=add_one, args=("beta",))
    first.start()
    assert started.wait(2)
    second.start()
    time.sleep(0.05)
    release.set()
    first.join(2)
    second.join(2)
    assert errors == []
    assert sorted(row["text"] for row in real(settings)) == ["alpha", "beta"]


def test_a_damaged_or_huge_list_is_left_unchanged(tmp_path):
    from atlas.memory_never import MAX_FILE_BYTES, NeverError, add, entries, instruction_lines, list_path

    settings = _settings(tmp_path)
    file = list_path(settings)
    file.parent.mkdir(parents=True)
    file.write_text("{", encoding="utf-8")
    assert entries(settings) == []
    try:
        add(settings, "tea")
    except NeverError as exc:
        assert "read" in str(exc).lower()
        assert "_" not in str(exc)
    else:
        raise AssertionError("a damaged list was overwritten")
    assert file.read_text(encoding="utf-8") == "{"

    token = "planted-never-line"
    huge = json.dumps({"entries": [{"id": "a", "text": token + ("x" * MAX_FILE_BYTES)}]})
    file.write_text(huge, encoding="utf-8")
    assert token not in "\n".join(instruction_lines(settings))
    try:
        add(settings, "tea")
    except NeverError as exc:
        assert "read" in str(exc).lower()
    else:
        raise AssertionError("a huge list was overwritten")
    assert token in file.read_text(encoding="utf-8")

    file.unlink()
    assert entries(settings) == []
    file.write_text("", encoding="utf-8")
    assert entries(settings) == []
    saved = add(settings, 'likes tea, "really"')
    assert saved["text"] == 'likes tea, "really"'
    parsed = json.loads(file.read_text(encoding="utf-8"))
    assert list(parsed) == ["entries"]
    assert parsed["entries"] == [{"id": saved["id"], "text": saved["text"]}]
    assert file.read_text(encoding="utf-8").endswith("\n")


def test_one_batch_keeps_a_single_case_variant(tmp_path):
    from atlas.memory_never import add_lines, entries

    settings = _settings(tmp_path)
    add_lines(settings, ["likes tea", "Likes tea", "- LIKES TEA", "a different line"])
    assert [row["text"] for row in entries(settings)] == ["likes tea", "a different line"]


def test_adding_the_same_line_again_returns_it_and_a_blank_is_refused(tmp_path):
    from atlas.memory_never import NeverError, add, entries

    settings = _settings(tmp_path)
    first = add(settings, "likes tea")
    again = add(settings, "  Likes tea ")
    assert again["id"] == first["id"]
    assert [row["text"] for row in entries(settings)] == ["likes tea"]
    with pytest.raises(NeverError) as blank:
        add(settings, "   ")
    assert "empty" in str(blank.value).lower()
    assert "_" not in str(blank.value)
    with pytest.raises(NeverError):
        add(settings, "-")
    assert [row["text"] for row in entries(settings)] == ["likes tea"]


def test_long_non_english_lines_stay_readable(tmp_path):
    from atlas.memory_never import add_lines, entries

    settings = _settings(tmp_path)
    lines = []
    for i in range(200):
        prefix = f"{i:04d} "
        lines.append(prefix + ("字" * (500 - len(prefix))))
    add_lines(settings, lines)
    saved = entries(settings)
    assert len(saved) == 200
    assert saved[0]["text"].startswith("0000")
    assert saved[-1]["text"].endswith("字")


def test_a_write_bigger_than_the_reader_allows_is_refused(tmp_path, monkeypatch):
    import atlas.memory_never as never

    settings = _settings(tmp_path)
    never.add(settings, "likes tea")
    monkeypatch.setattr(never, "MAX_FILE_BYTES", 180)
    with pytest.raises(never.NeverError) as exc:
        never.add(settings, "字" * 80)
    assert "hold" in str(exc.value).lower()
    assert "_" not in str(exc.value)
    assert [row["text"] for row in never.entries(settings)] == ["likes tea"]


def test_an_expired_approval_does_not_save_a_line(tmp_path, monkeypatch):
    from atlas.memory_never import entries

    settings = _settings(tmp_path)
    settings.memory_file.write_text(HEADER + "\n", encoding="utf-8")
    _note(settings, "a note")
    approval = propose_unattended(settings, prepare_proposal(HEADER + "\n- keep the window open\n"))
    path = settings.state_dir / "job_approvals.json"
    records = json.loads(path.read_text(encoding="utf-8"))
    records[0]["expires"] = 0
    path.write_text(json.dumps(records), encoding="utf-8")
    client, auth = _client(settings, monkeypatch)
    refused = client.post(
        f"/api/approvals/{approval}", headers=auth,
        json={"decision": "never", "lines": ["keep the window open"]})
    assert refused.status_code == 409
    assert entries(settings) == []
    from atlas.job_approvals import get
    assert get(settings, approval)["status"] == "expired"


def test_a_phone_is_refused_never_and_reading_only_before_the_card_is_looked_up(tmp_path, monkeypatch):
    import atlas.job_approvals as jobs
    from atlas.job_approvals import request
    from atlas.memory_never import entries

    settings = _settings(tmp_path)
    looked: list = []
    real_get = jobs.get

    def watching(*args, **kwargs):
        looked.append(args)
        return real_get(*args, **kwargs)

    monkeypatch.setattr(jobs, "get", watching)
    client, _auth = _client(settings, monkeypatch)
    phone = _phone(settings)
    shell_id = request(settings, "shell_run", {"command": "true"}, "asks", 60)
    for decision, body in (
        ("never", {"decision": "never", "lines": ["likes tea"]}),
        ("allow_read", {"decision": "allow_read"}),
    ):
        looked.clear()
        missing = client.post("/api/approvals/no-such-card", headers=phone, json=body)
        assert missing.status_code == 403, decision
        assert "computer" in missing.json()["detail"].lower()
        refused = client.post(f"/api/approvals/{shell_id}", headers=phone, json=body)
        assert refused.status_code == 403, decision
        assert looked == [], decision
    assert jobs.get(settings, shell_id)["status"] == "pending"
    assert entries(settings) == []


def test_never_on_a_missing_approval_writes_nothing(tmp_path, monkeypatch):
    from atlas.memory_never import entries, list_path

    settings = _settings(tmp_path)
    client, auth = _client(settings, monkeypatch)
    refused = client.post(
        "/api/approvals/no-such-card", headers=auth,
        json={"decision": "never", "lines": ["keep the window open"]})
    assert refused.status_code == 400
    assert entries(settings) == []
    assert not (settings.state_dir / "job_approvals.json").exists()
    assert not list_path(settings).exists()


def _finishes(fn, seconds=2):
    """Run ``fn`` in the background, and fail if it is still going after ``seconds``.

    A daemon thread is used so a function that does not return cannot hold the
    run open. This does not use an alarm signal, which some systems do not have.
    """
    caught = []

    def run():
        try:
            fn()
        except Exception as exc:
            caught.append(exc)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(seconds)
    if thread.is_alive():
        raise AssertionError(f"did not finish within {seconds} seconds")
    if caught:
        raise caught[0]


def test_a_blank_line_and_a_bullet_only_line_finish(tmp_path):
    """A blank line in memory or a proposal, and a bullet with no words, must finish."""
    from atlas.memory_never import NeverError, add, drop_blocked_additions

    settings = _settings(tmp_path)
    add(settings, "likes tea")
    current = HEADER + "\n\n- likes tea\n"
    proposal = HEADER + "\n\n- likes tea\n- a new fact\n"

    def run():
        drop_blocked_additions(settings, current, proposal)
        kept = drop_blocked_additions(settings, HEADER + "\n- likes tea\n", proposal)
        assert "a new fact" in kept
        try:
            add(settings, "-")
        except NeverError:
            pass

    _finishes(run)


def test_the_timeout_helper_works_without_an_alarm_signal(monkeypatch):
    """The helper has to finish, and to give up, where an alarm signal does not exist."""
    import signal

    monkeypatch.delattr(signal, "SIGALRM", raising=False)
    monkeypatch.delattr(signal, "setitimer", raising=False)
    monkeypatch.delattr(signal, "ITIMER_REAL", raising=False)
    ran = []

    def run():
        ran.append("done")

    _finishes(run, seconds=2)
    assert ran == ["done"]

    def hang():
        time.sleep(2)

    with pytest.raises(AssertionError, match="did not finish"):
        _finishes(hang, seconds=0.05)


def test_deciding_never_twice_keeps_only_the_first_lines(tmp_path, monkeypatch):
    from atlas.job_approvals import get
    from atlas.memory_never import entries

    settings = _settings(tmp_path)
    settings.memory_file.write_text(HEADER + "\n", encoding="utf-8")
    _note(settings, "a note")
    approval = propose_unattended(settings, prepare_proposal(HEADER + "\n- keep the window open\n"))
    client, auth = _client(settings, monkeypatch)
    first = client.post(
        f"/api/approvals/{approval}", headers=auth,
        json=_never(settings, approval, [0]))
    assert first.status_code == 200
    second = client.post(
        f"/api/approvals/{approval}", headers=auth,
        json={"decision": "never", "lines": ["a different line"]})
    assert second.status_code == 409
    assert [row["text"] for row in entries(settings)] == ["keep the window open"]
    assert get(settings, approval)["status"] == "deny"


def test_ticking_the_line_that_masks_like_another_saves_only_that_line(tmp_path, monkeypatch):
    """Two passwords that mask the same stay two lines, then an ordinary line.

    The card is given each line's own number. Ticking the ordinary line saves
    that line and nothing else.
    """
    from atlas.job_approvals import get
    from atlas.memory_never import entries

    settings = _settings(tmp_path)
    settings.memory_file.write_text(HEADER + "\n", encoding="utf-8")
    _note(settings, "a note")
    proposal = HEADER + "\n- password=cranberry!\n- password=blueberry!\n- likes tea\n"
    approval = propose_unattended(settings, prepare_proposal(proposal))
    record = get(settings, approval)
    numbered = record["memory_lines"]
    assert [row["n"] for row in numbered] == [0, 1, 2]
    assert numbered[0]["label"] == numbered[1]["label"]
    assert "cranberry" not in numbered[0]["label"]
    assert "blueberry" not in numbered[1]["label"]
    assert numbered[2] == {"n": 2, "label": "likes tea"}
    client, auth = _client(settings, monkeypatch)
    saved = client.post(
        f"/api/approvals/{approval}", headers=auth,
        json={"decision": "never", "lines": ["2"], "proposal_sha256": record["proposal_sha256"]})
    assert saved.status_code == 200, saved.text
    assert [row["text"] for row in entries(settings)] == ["likes tea"]


def test_a_superscript_digit_is_refused(tmp_path, monkeypatch):
    """A line number has to be plain digits. A superscript is a bad request."""
    from atlas.job_approvals import get
    from atlas.memory_never import entries

    settings = _settings(tmp_path)
    settings.memory_file.write_text(HEADER + "\n", encoding="utf-8")
    _note(settings, "a note")
    approval = propose_unattended(settings, prepare_proposal(HEADER + "\n- likes tea\n"))
    record = get(settings, approval)
    monkeypatch.setenv("ATLAS_WEB_TOKEN", "test-secret")
    from atlas.interfaces.web import build_app

    app = build_app(settings)
    client = TestClient(app, base_url="http://127.0.0.1:8765", raise_server_exceptions=False)
    response = client.post(
        f"/api/approvals/{approval}",
        headers={"Authorization": "Bearer " + app.state.auth.token},
        json={"decision": "never", "lines": ["²"], "proposal_sha256": record["proposal_sha256"]})
    assert response.status_code == 400
    assert entries(settings) == []
    assert get(settings, approval)["status"] == "pending"


def test_a_ticked_line_is_saved_from_the_suggestion_not_the_card(tmp_path, monkeypatch):
    """The card names a line by its place. The saved text comes from the suggestion file.

    A line that holds an ordinary path is ticked, saved, and dropped from the
    next suggestion. A digest that is not the suggestion's is refused, and
    nothing is saved.
    """
    from atlas.job_approvals import get
    from atlas.memory_never import entries

    path = "/Users/ada/Documents/Q3-2024/report.txt"
    line = f"Reports live at {path}"
    settings = _settings(tmp_path)
    settings.memory_file.write_text(HEADER + "\n", encoding="utf-8")
    _note(settings, "a note")
    proposal = HEADER + "\n- " + line + "\n- likes tea\n"
    approval = propose_unattended(settings, prepare_proposal(proposal))
    client, auth = _client(settings, monkeypatch)
    record = get(settings, approval)
    stale = client.post(
        f"/api/approvals/{approval}", headers=auth,
        json={"decision": "never", "lines": ["0"], "proposal_sha256": "0" * 64})
    assert stale.status_code == 400, stale.text
    assert "_" not in stale.json()["detail"]
    assert get(settings, approval)["status"] == "pending"
    assert entries(settings) == []

    saved = client.post(
        f"/api/approvals/{approval}", headers=auth,
        json={"decision": "never", "lines": ["0"], "proposal_sha256": record["proposal_sha256"]})
    assert saved.status_code == 200, saved.text
    kept = entries(settings)
    assert [row["text"] for row in kept] == [line]
    assert path in kept[0]["text"]
    assert "[redacted]" not in kept[0]["text"]

    propose_unattended(settings, prepare_proposal(proposal))
    stored = (settings.workspace / "MEMORY.proposed.md").read_text(encoding="utf-8")
    assert line not in stored
    assert path not in stored
    assert "likes tea" in stored
