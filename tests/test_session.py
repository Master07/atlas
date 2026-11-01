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
