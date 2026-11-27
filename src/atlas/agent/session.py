from __future__ import annotations

import json
import sqlite3
import time
import uuid
import unicodedata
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
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "CREATE TABLE IF NOT EXISTS sessions "
                "(id TEXT PRIMARY KEY, created REAL, updated REAL, messages TEXT)"
            )
            columns = {row[1] for row in conn.execute("PRAGMA table_info(sessions)")}
            for column, declaration in (("title", "TEXT DEFAULT ''"), ("message_count", "INTEGER DEFAULT 0")):
                if column not in columns:
                    conn.execute(f"ALTER TABLE sessions ADD COLUMN {column} {declaration}")
            if not {"title", "message_count"}.issubset(columns):
                for sid, payload in conn.execute("SELECT id, messages FROM sessions"):
                    messages = json.loads(payload)
                    from ..providers.errors import redact_messages

                    title, count = self._metadata(redact_messages(messages))
                    conn.execute("UPDATE sessions SET title=?, message_count=? WHERE id=?", (title, count, sid))

    @staticmethod
    def _metadata(messages):
        first = next((str(m.get("content") or "") for m in messages if m.get("role") == "user"), "")
        title = ''.join(c for c in first if not unicodedata.category(c).startswith('C'))[:80]
        return title, sum(m.get("role") != "system" for m in messages)

    def exists(self, sid):
        with self._connect() as conn:
            return conn.execute("SELECT 1 FROM sessions WHERE id=?", (sid,)).fetchone() is not None

    def delete(self, sid):
        with self._connect() as conn:
            conn.execute("DELETE FROM sessions WHERE id=?", (sid,))

    def list(self, limit=50, offset=0):
        with self._connect() as conn:
            rows = conn.execute("SELECT id, created, updated, title, message_count FROM sessions ORDER BY updated DESC LIMIT ? OFFSET ?", (max(0, min(limit, 500)), max(0, offset))).fetchall()
        return [dict(zip(("id", "created", "updated", "title", "message_count"), row)) for row in rows]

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
        from ..providers.errors import redact_messages

        # Stored history never holds a registered secret: a later run may not have it
        # registered any more (rotated, or not loaded), and then couldn't mask it.
        masked = redact_messages(messages)
        payload = json.dumps([_msg_to_json(m) for m in masked])
        title, count = self._metadata(masked)
        with self._connect() as conn:
            conn.execute(
                "UPDATE sessions SET messages=?, updated=?, title=?, message_count=? WHERE id=?",
                (payload, time.time(), title, count, sid),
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
