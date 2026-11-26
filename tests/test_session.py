from __future__ import annotations

import threading
from pathlib import Path

from atlas.agent.session import SessionStore


def test_session_store_works_across_threads(tmp_path: Path) -> None:
    store = SessionStore(tmp_path / "sessions.db")
    sid = store.new()
    store.save(sid, [{"role": "user", "content": "hi"}])

    result: dict = {}

    def work() -> None:
        result["loaded"] = store.load(sid)
        store.save(sid, [{"role": "user", "content": "from worker"}])

    thread = threading.Thread(target=work)
    thread.start()
    thread.join(timeout=5)

    assert result["loaded"][0]["content"] == "hi"
    assert store.load(sid)[0]["content"] == "from worker"


def test_session_store_roundtrip(tmp_path: Path) -> None:
    store = SessionStore(tmp_path / "sessions.db")
    sid = store.new()
    assert store.load(sid) == []
    store.save(sid, [{"role": "assistant", "content": "ok"}])
    assert store.load(sid) == [{"role": "assistant", "content": "ok"}]


def test_migrates_legacy_table_without_losing_history(tmp_path):
    import sqlite3
    import json
    path = tmp_path/'legacy.db'
    messages = [{'role':'user','content':'old title'}]
    with sqlite3.connect(path) as conn:
        conn.execute('CREATE TABLE sessions (id TEXT PRIMARY KEY, created REAL, updated REAL, messages TEXT)')
        conn.execute('INSERT INTO sessions VALUES (?,?,?,?)',('a'*12,1,2,json.dumps(messages)))
    store = SessionStore(path)
    assert store.load('a'*12) == messages
    assert store.list()[0]['title'] == 'old title'
    assert SessionStore(path).list()[0]['message_count'] == 1
