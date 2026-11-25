from __future__ import annotations

import json
import sqlite3
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

from ..providers.base import ToolCall


def _msg_to_json(m: dict) -> dict:
    out: dict = {"role": m["role"]}
    if m.get("content") is not None:
        out["content"] = m["content"]
    if m.get("tool_calls"):
        out["tool_calls"] = [
            {"id": tc.id, "name": tc.name, "arguments": tc.arguments} for tc in m["tool_calls"]
        ]
    if m.get("tool_call_id"):
        out["tool_call_id"] = m["tool_call_id"]
    if m.get("name"):
        out["name"] = m["name"]
    return out


def _json_to_msg(d: dict) -> dict:
    m: dict = {"role": d["role"], "content": d.get("content")}
    if d.get("tool_calls"):
        m["tool_calls"] = [ToolCall(**tc) for tc in d["tool_calls"]]
    if d.get("tool_call_id"):
        m["tool_call_id"] = d["tool_call_id"]
    if d.get("name"):
        m["name"] = d["name"]
    return m


class SessionStore:
    """Persists conversation history to a local SQLite database."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS sessions "
                "(id TEXT PRIMARY KEY, created REAL, updated REAL, messages TEXT)"
            )

    @contextmanager
    def _connect(self):
        """A fresh connection per call: web/Telegram run the agent in worker threads, and
        SQLite connections are bound to the thread that created them."""
        conn = sqlite3.connect(str(self.db_path), timeout=5)
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def new(self) -> str:
        sid = uuid.uuid4().hex[:12]
        now = time.time()
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO sessions (id, created, updated, messages) VALUES (?,?,?,?)",
                (sid, now, now, "[]"),
            )
        return sid

    def save(self, sid: str, messages: list[dict]) -> None:
        payload = json.dumps([_msg_to_json(m) for m in messages])
        with self._connect() as conn:
            conn.execute(
                "UPDATE sessions SET messages=?, updated=? WHERE id=?",
                (payload, time.time(), sid),
            )

    def latest(self) -> str | None:
        """The most recently updated session id, or None when there are none."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id FROM sessions ORDER BY updated DESC LIMIT 1"
            ).fetchone()
        return row[0] if row else None

    def load(self, sid: str) -> list[dict]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT messages FROM sessions WHERE id=?", (sid,)
            ).fetchone()
        if not row:
            return []
        return [_json_to_msg(d) for d in json.loads(row[0])]
