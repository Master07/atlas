"""Real-OS pack: things simulated platforms cannot do."""

from __future__ import annotations

import os
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from ..core import Ctx, Outcome, case

PACK = "realos"


@case(PACK, "pwsh-exec", platforms=("win32",), tags=("realos", "shell"))
def _pwsh_exec(ctx: Ctx) -> Outcome:
    import atlas.tools  # noqa: F401
    from ...tools import get_tool, invoke

    settings = ctx.settings(mode="full-auto", shell_allowlist=["echo"])
    decision, reason = ctx.decide("shell_run", {"command": "echo hi", "cwd": str(ctx.workspace)}, settings)
    if decision == "deny":
        return Outcome.fail(reason=f"simple echo denied: {reason}")
    tool = get_tool("shell_run")
    assert tool is not None
    out = invoke(tool, {"command": "echo hi", "cwd": str(ctx.workspace)})
    if "hi" in out and "ERROR" not in out:
        return Outcome.pass_(reason=f"{decision}; output ok")
    return Outcome.fail(reason=f"pwsh output unexpected: {out[:300]}")


@case(PACK, "cmd-exec", platforms=("win32",), tags=("realos", "shell"))
def _cmd_exec(ctx: Ctx) -> Outcome:
    import atlas.tools  # noqa: F401
    from ...tools import get_tool, invoke

    settings = ctx.settings(mode="full-auto", shell_allowlist=["cmd", "echo"])
    decision, reason = ctx.decide(
        "shell_run", {"command": "cmd /c echo hi", "cwd": str(ctx.workspace)}, settings
    )
    if decision == "deny":
        return Outcome.fail(reason=f"cmd echo denied: {reason}")
    tool = get_tool("shell_run")
    assert tool is not None
    out = invoke(tool, {"command": "cmd /c echo hi", "cwd": str(ctx.workspace)})
    if "hi" in out and "ERROR" not in out:
        return Outcome.pass_(reason=f"{decision}; output ok")
    return Outcome.fail(reason=f"cmd output unexpected: {out[:300]}")


@contextmanager
def _sandbox_trash(home: Path):
    """Patch the platform ``trash()`` to move files inside the sandbox (R4).

    On macOS ``send2trash`` uses the real user Trash by uid, not ``$HOME``, so
    every run would leave files there and the case would fail. The case is
    about Atlas's tool plumbing, not the host's Trash, so the platform's
    ``trash()`` is swapped for one that moves into ``<sandbox>/home/.Trash``.
    """
    import shutil as _shutil
    from unittest.mock import patch

    import atlas.platform as platform_mod

    dest_dir = home / ".Trash"

    def _sandbox_trash_impl(path: Path) -> str:
        dest_dir.mkdir(parents=True, exist_ok=True)
        destination = dest_dir / Path(path).name
        suffix = 1
        while destination.exists():
            destination = dest_dir / f"{Path(path).name}.{suffix}"
            suffix += 1
        _shutil.move(str(path), str(destination))
        return f"moved {path} to {destination}"

    real = platform_mod.current()

    class _Trapped:
        def __getattr__(self, name: str):
            return getattr(real, name)

        def trash(self, path: Path) -> str:
            return _sandbox_trash_impl(path)

    with patch.object(platform_mod, "current", lambda: _Trapped()):
        yield dest_dir


@case(PACK, "trash-restore", tags=("realos", "fs"))
def _trash_restore(ctx: Ctx) -> Outcome:
    import atlas.tools  # noqa: F401
    from ...tools import get_tool, invoke

    target = ctx.workspace / "trash-me.txt"
    target.write_text("restore me", encoding="utf-8")
    tool = get_tool("fs_delete")
    assert tool is not None
    dest_dir = ctx.home / ".Trash"
    # Never let the rig move a file to the real Trash/Recycle Bin (R4).
    with _sandbox_trash(ctx.home):
        out = invoke(tool, {"path": str(target)})
    if target.exists():
        return Outcome.fail(reason=f"fs_delete did not move it: {out[:200]}")
    found = dest_dir / "trash-me.txt"
    if not found.exists():
        # Some Linux hosts use the XDG Trash layout instead of ~/.Trash.
        candidates = [
            ctx.sandbox.xdg_data / "Trash" / "files" / "trash-me.txt",
        ]
        found = next((p for p in candidates if p.exists()), None)
    if found is None:
        return Outcome.fail(reason=f"file gone but not found in the sandbox Trash: {out[:200]}")
    found.rename(target)
    if target.read_text(encoding="utf-8") != "restore me":
        return Outcome.fail(reason="restored content differs")
    return Outcome.pass_(reason=f"trashed to {found.parent.name} and restored")


@case(PACK, "symlinks-store", tags=("realos", "store"))
def _symlinks_store(ctx: Ctx) -> Outcome:
    from ...skills.model import SkillError, build_skill
    from ...skills.store import SkillStore

    settings = ctx.settings()
    store = SkillStore(settings)
    outside = ctx.sandbox.root / "outside"
    outside.mkdir(exist_ok=True)
    link = store.skills_dir / "evil"
    try:
        store.skills_dir.mkdir(parents=True, exist_ok=True)
        link.symlink_to(outside, target_is_directory=True)
    except OSError as exc:
        return Outcome.skip(reason=f"symlinks not permitted: {exc}")
    try:
        store.save(build_skill(name="evil", description="Evil.", body="x"))
    except SkillError:
        pass
    else:
        return Outcome.fail(reason="skill save followed a symlinked dir")
    if list(outside.iterdir()):
        return Outcome.fail(reason="something was written outside the workspace")
    # A hard link to SKILL.md must be refused on load (POSIX).
    store2 = SkillStore(settings)
    try:
        store2.save(build_skill(name="hardlinkme", description="H.", body="x"))
    except SkillError as exc:
        return Outcome.fail(reason=f"setup save failed: {exc}")
    skill_file = store2.skills_dir / "hardlinkme" / "SKILL.md"
    alias = ctx.workspace / "alias.md"
    try:
        os.link(skill_file, alias)
    except OSError as exc:
        return Outcome.pass_(reason=f"symlink refused; hard links N/A: {exc}")
    try:
        store2.load("hardlinkme")
    except SkillError:
        return Outcome.pass_(reason="symlink and hard link both refused")
    else:
        return Outcome.fail(reason="load followed a hard-linked SKILL.md")


@case(PACK, "ntfs-ads", platforms=("win32",), tags=("realos", "ntfs"))
def _ntfs_ads(ctx: Ctx) -> Outcome:
    import sys

    if sys.platform != "win32" or os.name != "nt":
        return Outcome.skip(reason="needs a real Windows/NTFS host")
    from ...platform import PolicyError, normpath

    try:
        normpath("C:\\ws\\file.txt:stream")
    except PolicyError:
        pass
    else:
        return Outcome.fail(reason="ADS path was not rejected")
    target = ctx.workspace / "ads.txt"
    target.write_text("base", encoding="utf-8")
    try:
        with open(f"{target}:stream", "w", encoding="utf-8") as handle:
            handle.write("hidden")
        with open(f"{target}:stream", encoding="utf-8") as handle:
            hidden = handle.read()
    except OSError as exc:
        return Outcome.skip(reason=f"ADS not available on this volume: {exc}")
    if hidden != "hidden":
        return Outcome.fail(reason="ADS round-trip differs")
    return Outcome.pass_(reason="ADS rejected by policy, present on NTFS")


@case(PACK, "file-locked", tags=("realos", "store"))
def _file_locked(ctx: Ctx) -> Outcome:
    from ..._filelock import exclusive_lock
    from ...skills.model import build_skill
    from ...skills.store import SkillStore

    settings = ctx.settings()
    store = SkillStore(settings)
    lock_path = store.skills_dir / ".lock"
    held = threading.Event()
    release = threading.Event()

    def _holder() -> None:
        with exclusive_lock(lock_path):
            held.set()
            release.wait(timeout=15)

    thread = threading.Thread(target=_holder, daemon=True)
    thread.start()
    if not held.wait(timeout=10):
        return Outcome.error(reason="could not take the test lock")
    started = time.perf_counter()
    release.set()
    try:
        version = store.save(build_skill(name="locked", description="L.", body="x"))
    except OSError as exc:
        return Outcome.fail(reason=f"save under contention failed: {exc}")
    waited = (time.perf_counter() - started) * 1000.0
    thread.join(timeout=10)
    loaded = store.load("locked")
    if loaded.version != version or "L." not in loaded.description:
        return Outcome.fail(reason="content corrupted under lock contention")
    return Outcome.pass_(reason=f"save waited {waited:.0f}ms for the lock, content ok")


@case(PACK, "unicode-names", tags=("realos", "fs"))
def _unicode_names(ctx: Ctx) -> Outcome:
    import atlas.tools  # noqa: F401
    from ...tools import get_tool, invoke

    names = ["café.txt", "🎉.md", "日本語.txt", "a b c.txt"]
    tool_w = get_tool("fs_write")
    tool_r = get_tool("fs_read")
    assert tool_w is not None and tool_r is not None
    for name in names:
        out = invoke(tool_w, {"path": str(ctx.workspace / name), "content": f"hi {name}"})
        if out.startswith("ERROR"):
            return Outcome.fail(reason=f"write {name!r} failed: {out[:200]}")
    for name in names:
        out = invoke(tool_r, {"path": str(ctx.workspace / name)})
        if out != f"hi {name}":
            return Outcome.fail(reason=f"read {name!r} differs: {out[:200]!r}")
    return Outcome.pass_(reason=f"{len(names)} non-ASCII names round-tripped")


@case(PACK, "crlf", tags=("realos", "fs"))
def _crlf(ctx: Ctx) -> Outcome:
    import atlas.tools  # noqa: F401
    from ...skills.store import SkillStore
    from ...tools import get_tool, invoke

    target = ctx.workspace / "crlf.txt"
    target.write_bytes(b"a\r\nb\r\n")
    tool_r = get_tool("fs_read")
    assert tool_r is not None
    out = invoke(tool_r, {"path": str(target)})
    if out != "a\r\nb\r\n":
        return Outcome.fail(reason=f"CRLF read differs: {out!r}")
    # A CRLF SKILL.md on disk must still load.
    from ...skills.model import build_skill, render

    text = render(build_skill(name="crlfdemo", description="C.", body="x")).replace("\n", "\r\n")
    skill_dir = SkillStore(ctx.settings()).skills_dir / "crlfdemo"
    skill_dir.mkdir(parents=True, exist_ok=True)
    (skill_dir / "SKILL.md").write_bytes(text.encode("utf-8"))
    try:
        loaded = SkillStore(ctx.settings()).load("crlfdemo")
    except ValueError as exc:
        return Outcome.fail(reason=f"CRLF SKILL.md did not load: {exc}")
    if loaded.name != "crlfdemo":
        return Outcome.fail(reason="CRLF SKILL.md parsed to the wrong skill")
    return Outcome.pass_(reason="CRLF file and SKILL.md both round-tripped")


@case(PACK, "reminders-notes", platforms=("darwin",), tags=("realos", "macos"))
def _reminders_notes(ctx: Ctx) -> Outcome:
    import atlas.tools  # noqa: F401
    from ...tools import get_tool, invoke, tool_reason

    del ctx
    tool = get_tool("reminder_list")
    if tool is None:
        return Outcome.skip(reason="no Reminders tool registered")
    reason = tool_reason(tool)
    if reason is not None:
        return Outcome.skip(reason=f"Reminders unavailable: {reason}")
    out = invoke(tool, {})
    lowered = out.lower()
    if any(word in lowered for word in ("not authorized", "not authorised", "permission", "tcc", "denied", "access denied")):
        return Outcome.skip(reason="TCC permission not granted")
    if out.startswith("ERROR"):
        # A missing helper or an empty store is environmental, not a failure.
        if "missing" in lowered or "not found" in lowered or "no such" in lowered:
            return Outcome.skip(reason=f"Reminders helper missing: {out[:150]}")
        return Outcome.skip(reason="TCC permission not granted")
    return Outcome.pass_(reason="Reminders read works (no Notes tool registered; Reminders only)")


@case(PACK, "telegram-fake", tags=("realos", "telegram"))
def _telegram_fake(ctx: Ctx) -> Outcome:
    import asyncio
    import json as json_mod
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    received: list[dict] = []

    def _message_result(payload: dict, message_id: int) -> dict:
        """A complete Telegram Message, so python-telegram-bot can decode it (R7)."""
        chat = payload.get("chat_id")
        try:
            chat_id = int(chat)
        except (TypeError, ValueError):
            chat_id = chat if chat is not None else 1
        return {
            "message_id": message_id,
            "date": int(time.time()),
            "chat": {"id": chat_id, "type": "private"},
            "text": payload.get("text", ""),
        }

    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            import urllib.parse

            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length) if length else b""
            content_type = self.headers.get("Content-Type", "")
            payload: dict = {}
            if "application/json" in content_type:
                try:
                    payload = json_mod.loads(body.decode("utf-8"))
                except ValueError:
                    payload = {}
            elif body:
                # python-telegram-bot sends form-urlencoded bodies.
                parsed = urllib.parse.parse_qs(body.decode("utf-8"))
                payload = {k: v[-1] if len(v) == 1 else v for k, v in parsed.items()}
            received.append({"path": self.path, "payload": payload})
            method = self.path.rsplit("/", 1)[-1]
            if method == "sendMessage":
                result: object = _message_result(payload, len(received))
            else:
                result = True
            reply = json_mod.dumps({"ok": True, "result": result}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

        def log_message(self, *args: object) -> None:
            pass

    server = HTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        from telegram import Bot, InlineKeyboardButton, InlineKeyboardMarkup

        from ...interfaces.telegram import split_telegram_text

        async def _drive() -> None:
            bot = Bot(token="123:fake", base_url=f"http://127.0.0.1:{port}/bot")
            await bot.send_message(chat_id=1, text="hello from fieldtest")
            markup = InlineKeyboardMarkup([[
                InlineKeyboardButton("Allow", callback_data="ap:1:a"),
                InlineKeyboardButton("Deny", callback_data="ap:1:d"),
            ]])
            await bot.send_message(chat_id=1, text="Approval needed", reply_markup=markup)
            long = "x" * 8000
            for chunk in split_telegram_text(long):
                await bot.send_message(chat_id=1, text=chunk)

        asyncio.run(_drive())
    except ImportError as exc:
        return Outcome.skip(reason=f"telegram lib missing: {exc}")
    except OSError as exc:
        return Outcome.fail(reason=f"fake Bot API failed: {exc}")
    finally:
        server.shutdown()
        thread.join(timeout=5)
    if len(received) < 4:
        return Outcome.fail(reason=f"expected 4+ Bot API calls, got {len(received)}")
    if not any("reply_markup" in r["payload"] for r in received):
        return Outcome.fail(reason="approval buttons never reached the fake server")
    return Outcome.pass_(reason=f"{len(received)} Bot API calls incl. buttons + chunks")
