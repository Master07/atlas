"""Phase E2a: single supervised process, unified SQLite approval store, and service/offboard hooks."""
from __future__ import annotations

import asyncio
from contextlib import closing
import inspect
import json
import os
import plistlib
import sqlite3
import stat
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from atlas import cli, job_approvals, scheduler
from atlas.approvals import ApprovalBroker, Confirmation
from atlas.config import Settings
from atlas.interfaces.telegram import build_application
from atlas.interfaces.web import build_app
from atlas.lifecycle.offboard import SingleInstallServiceHook, run_offboard, single_install_hooks
from atlas.lifecycle.offboard_plan import build_plan
from atlas.lifecycle.suspension import is_suspended, resume, suspend
from atlas.memory_maintenance import propose_unattended
from atlas.service.common import read_manifest
from atlas.service.macos import LABEL, plist_path
from atlas.service.manage import install_service, service_status, uninstall_service
from atlas.service.run import run_service
from atlas.tasks.store import TaskStore


def _settings(tmp_path: Path) -> Settings:
    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    state = tmp_path / "state"
    state.mkdir(parents=True, exist_ok=True)
    cfg = tmp_path / "atlas.toml"
    cfg.write_text(f'workspace = {json.dumps(str(ws))}\nstate_dir = {json.dumps(str(state))}\n', encoding="utf-8")
    s = Settings(workspace=ws, state_dir=state)
    s.web.token_env = "ATLAS_WEB_TOKEN_E2A_TEST"
    return s


def _auth_client(settings: Settings, monkeypatch: pytest.MonkeyPatch, *, broker=None):
    monkeypatch.setenv(settings.web.token_env, "test-secret-e2a")
    app = build_app(settings, broker=broker)
    client = TestClient(app, base_url="http://127.0.0.1:8765")
    headers = {"Authorization": "Bearer test-secret-e2a"}
    return app, client, headers


def _tg_find_handler(tg_app, command: str | None = None):
    for handler in tg_app.handlers.get(0, []):
        if command is None and handler.__class__.__name__ == "CallbackQueryHandler":
            return handler.callback
        if command is not None and command in getattr(handler, "commands", ()):
            return handler.callback
    raise AssertionError(f"Handler not found: {command!r}")


def _tg_make_update(*, user_id: int = 101, chat_id: int = 101, callback_data: str | None = None):
    replies: list[dict] = []

    class FakeMsg:
        def __init__(self):
            self.text = "card"

        async def reply_text(self, text, **kwargs):
            replies.append({"kind": "reply_text", "text": text, "kwargs": kwargs})
            return SimpleNamespace(text=text)

        async def edit_text(self, text, **kwargs):
            replies.append({"kind": "edit_text", "text": text, "kwargs": kwargs})
            self.text = text

        async def edit_reply_markup(self, reply_markup=None):
            replies.append({"kind": "edit_markup", "reply_markup": reply_markup})

    msg = FakeMsg()
    user = SimpleNamespace(id=user_id, username="owner")
    chat = SimpleNamespace(id=chat_id, type="private")
    if callback_data is None:
        return SimpleNamespace(
            effective_user=user,
            effective_chat=chat,
            effective_message=msg,
            message=msg,
            callback_query=None,
        ), replies

    class FakeQuery:
        def __init__(self, data: str):
            self.data = data
            self.message = msg
            self.from_user = user

        async def answer(self, text: str | None = None, show_alert: bool = False):
            replies.append({"kind": "answer", "text": text, "show_alert": show_alert})

        async def edit_message_text(self, text: str, **kwargs):
            replies.append({"kind": "edit_message_text", "text": text, "kwargs": kwargs})

        async def edit_message_reply_markup(self, reply_markup=None):
            replies.append({"kind": "edit_markup", "reply_markup": reply_markup})

    return SimpleNamespace(
        effective_user=user,
        effective_chat=chat,
        effective_message=msg,
        message=msg,
        callback_query=FakeQuery(callback_data),
    ), replies


class _FakeLaunchd:
    def __init__(self, *, uid: int = 501, stick_loaded: bool = False):
        self.uid = uid
        self.loaded: set[str] = set()
        self.calls: list[list[str]] = []
        self.stick_loaded = stick_loaded

    def __call__(self, argv: list[str]) -> tuple[int, str]:
        self.calls.append(list(argv))
        if argv and argv[0].endswith("plutil") and "-lint" in argv:
            try:
                plistlib.loads(Path(argv[-1]).read_bytes())
                return (0, f"{argv[-1]}: OK")
            except Exception as exc:
                return (1, str(exc))
        if not argv or argv[0] != "launchctl":
            return (1, "unsupported")
        sub = argv[1] if len(argv) > 1 else ""
        target = argv[2] if len(argv) > 2 else ""
        if sub == "bootstrap":
            label = plistlib.loads(Path(argv[3]).read_bytes())["Label"]
            self.loaded.add(f"{target}/{label}")
            return (0, "")
        if sub == "bootout":
            if "/" in target and target.count("/") >= 2:
                if target in self.loaded:
                    if not self.stick_loaded:
                        self.loaded.discard(target)
                    return (0, "")
                return (3, "Could not find service")
            return (0, "")
        if sub == "kickstart":
            service = argv[-1]
            if service in self.loaded:
                return (0, "")
            return (113, "Could not find service")
        if sub == "print":
            if target in self.loaded:
                return (0, f"state = running\nprogram = atlas\n")
            return (113, f"Could not find service \"{target}\" in domain")
        return (0, "")


def test_unified_approval_store_path_mode_masking_and_single_winner(tmp_path: Path) -> None:
    from atlas.approvals import ApprovalStore

    settings = _settings(tmp_path)
    store = ApprovalStore(settings)

    secret_token = "ghp_super_secret_token_987654"
    secret_url = f"https://alice:topsecretpw@api.example.com/v1?access_token={secret_token}&page=2"
    aid = store.create_pending(
        surface="scheduler",
        kind="tool",
        tool="web_fetch",
        args={"url": secret_url, "api_key": secret_token, "keep": "safe-value"},
        reason=f"fetch using token={secret_token}",
        preview=f"GET {secret_url}",
        job_name="daily-sync",
        timeout=60,
    )

    db_path = settings.state_dir / "approvals.db"
    assert db_path.is_file()
    assert not (settings.state_dir / "job_approvals.json").exists()
    if os.name == "posix":
        assert stat.S_IMODE(db_path.stat().st_mode) == 0o600

    raw_bytes = db_path.read_bytes()
    assert b"super_secret" not in raw_bytes
    assert b"topsecretpw" not in raw_bytes

    # Race two resolutions across threads against the same SQLite row: only one may win.
    barrier = threading.Barrier(2)
    results: list[tuple[str, bool]] = []
    lock = threading.Lock()

    def race(decision: str) -> None:
        barrier.wait(timeout=5)
        ok, _msg, _rec = store.resolve(aid, decision, decided_by=f"racer-{decision}")
        with lock:
            results.append((decision, ok))

    t1 = threading.Thread(target=race, args=("allow",))
    t2 = threading.Thread(target=race, args=("deny",))
    t1.start()
    t2.start()
    t1.join(timeout=5)
    t2.join(timeout=5)

    assert len(results) == 2
    winners = [d for d, ok in results if ok]
    losers = [d for d, ok in results if not ok]
    assert len(winners) == 1
    assert len(losers) == 1

    rec = store.get(aid)
    assert rec is not None
    assert rec["status"] == winners[0]
    assert "preview" not in rec
    assert store.list_pending() == []


def test_no_session_grants_for_tasks_or_scheduler_approvals(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from atlas.approvals import ApprovalStore

    settings = _settings(tmp_path)
    settings.telegram.enabled = True
    settings.telegram.allow_users = [101]
    settings.surfaces.allow_mutations = ("web", "telegram")
    monkeypatch.setenv(settings.telegram.token_env, "123456:FAKE_TELEGRAM_TOKEN")
    broker = ApprovalBroker(settings=settings, timeout=5, allow_mutations=("web", "telegram"))
    store: ApprovalStore = broker.store
    _, client, headers = _auth_client(settings, monkeypatch, broker=broker)

    # 1. Task approval cannot be granted for "session".
    task_granted = threading.Event()
    task_done = threading.Event()
    task_results: list[bool] = []

    def ask_task() -> None:
        ok = broker.decide(
            "web",
            Confirmation(
                tool="shell_run",
                question="Run shell command?",
                args={"command": "echo hi"},
                reason="run command",
                session_id="sess-task",
                task_id="task-1",
                task_title="Background build",
            ),
            on_wait=lambda waiting, *_: task_granted.set() if waiting else None,
        )
        task_results.append(ok)
        task_done.set()

    t = threading.Thread(target=ask_task, daemon=True)
    t.start()
    assert task_granted.wait(timeout=3)
    task_aid = store.list_pending()[0]["id"]

    # Cockpit refuses "session" on a task approval (400) and leaves it pending.
    r = client.post(f"/api/approvals/{task_aid}", json={"decision": "session"}, headers=headers)
    assert r.status_code == 400
    assert "every time" in r.json()["detail"].lower() or "session" in r.json()["detail"].lower()
    with pytest.raises(ValueError, match="every time"):
        broker.resolve(task_aid, "session")
    assert store.resolve(task_aid, "session")[0] is False

    # Telegram inline "ap:<id>:s" also refuses "session" on a task approval.
    tg_app = build_application(settings, broker=broker)
    cb_handler = _tg_find_handler(tg_app)
    upd, replies = _tg_make_update(callback_data=f"ap:{task_aid}:s")
    asyncio.run(cb_handler(upd, SimpleNamespace(args=[])))
    assert store.get(task_aid)["status"] == "pending"
    assert any(
        "every time" in (item.get("text") or "").lower() or "session" in (item.get("text") or "").lower()
        for item in replies
    )

    # Explicit one-time "allow" succeeds.
    r_ok = client.post(f"/api/approvals/{task_aid}", json={"decision": "allow"}, headers=headers)
    assert r_ok.status_code == 200
    assert task_done.wait(timeout=3)
    assert task_results == [True]

    # 2. Scheduler approval cannot be granted for "session".
    job_aid = job_approvals.request(settings, "shell_run", {"command": "echo job"}, "scheduled", 60, job_name="nightly")
    r_job_s = client.post(f"/api/approvals/{job_aid}", json={"decision": "session"}, headers=headers)
    assert r_job_s.status_code == 400
    assert store.get(job_aid)["status"] == "pending"

    # 3. Normal conversational approval (no task_id, not scheduler) STILL supports "session".
    chat_wait = threading.Event()
    chat_done = threading.Event()
    chat_out: list[bool] = []

    def ask_chat() -> None:
        chat_out.append(
            broker.decide(
                "web",
                Confirmation(
                    tool="fs_write",
                    question="Write note?",
                    args={"path": "note.md", "content": "hi"},
                    reason="write file",
                    session_id="sess-chat",
                ),
                on_wait=lambda waiting, *_: chat_wait.set() if waiting else None,
            )
        )
        chat_done.set()

    tc = threading.Thread(target=ask_chat, daemon=True)
    tc.start()
    assert chat_wait.wait(timeout=3)
    chat_aid = [r for r in store.list_pending() if r["id"] != job_aid][0]["id"]
    r_chat_s = client.post(f"/api/approvals/{chat_aid}", json={"decision": "session"}, headers=headers)
    assert r_chat_s.status_code == 200
    assert chat_done.wait(timeout=3)
    assert chat_out == [True]


def test_post_suspension_refuses_allow_and_session_everywhere(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _settings(tmp_path)
    settings.telegram.enabled = True
    settings.telegram.allow_users = [101]
    monkeypatch.setenv(settings.telegram.token_env, "123456:FAKE_TELEGRAM_TOKEN")
    monkeypatch.setenv("ATLAS_CONFIG", str(tmp_path / "atlas.toml"))
    monkeypatch.setenv("ATLAS_STATE_DIR", str(settings.state_dir))
    monkeypatch.setenv("ATLAS_WORKSPACE", str(settings.workspace))
    monkeypatch.setattr(scheduler, "deliver", lambda *_a, **_kw: True)

    broker = ApprovalBroker(settings=settings, timeout=5, allow_mutations=("web", "telegram"))
    store = broker.store
    _, client, headers = _auth_client(settings, monkeypatch, broker=broker)
    tg_app = build_application(settings, broker=broker)
    approve_cmd = _tg_find_handler(tg_app, "approve")
    cb_handler = _tg_find_handler(tg_app)

    # Create pending approvals across surfaces before suspension.
    sched_id = job_approvals.request(settings, "shell_run", {"command": "echo hi"}, "job", 60, job_name="nightly")
    mem_id = propose_unattended(settings, "# MEMORY.md\n- rule\n")
    live_id = store.create_pending(
        surface="telegram",
        kind="tool",
        tool="shell_run",
        args={"command": "ls"},
        reason="telegram check",
        session_id="tg-1",
        requester="101",
        timeout=60,
    )

    suspend(settings, "incident investigation", by="terminal")

    # 1. Direct store / broker resolve refuses allow and session while suspended.
    for aid in (sched_id, mem_id, live_id):
        ok_s, msg_s, _ = store.resolve(aid, "allow")
        assert ok_s is False
        assert "suspend" in msg_s.lower()
        assert broker.resolve(aid, "allow") is False
        assert store.get(aid)["status"] == "pending"

    # 2. Cockpit refuses all allow/session with 423.
    for aid in (sched_id, mem_id, live_id):
        for dec in ("allow", "session"):
            r = client.post(f"/api/approvals/{aid}", json={"decision": dec}, headers=headers)
            assert r.status_code == 423, f"{aid}/{dec}: {r.status_code} {r.text}"
            assert "suspend" in r.json()["detail"].lower()

    # 3. CLI `atlas approvals allow` refuses with non-zero exit code.
    cli_res = CliRunner().invoke(cli.app, ["approvals", "allow", sched_id])
    assert cli_res.exit_code != 0
    assert "suspend" in cli_res.output.lower()
    assert store.get(sched_id)["status"] == "pending"

    # 4. Telegram `/approve` and inline callback refuse without resolving.
    upd1, rep1 = _tg_make_update()
    asyncio.run(approve_cmd(upd1, SimpleNamespace(args=[sched_id])))
    assert store.get(sched_id)["status"] == "pending"
    assert any("suspend" in (x.get("text") or "").lower() for x in rep1)

    upd2, rep2 = _tg_make_update(callback_data=f"ap:{live_id}:a")
    asyncio.run(cb_handler(upd2, SimpleNamespace(args=[])))
    assert store.get(live_id)["status"] == "pending"
    assert any("suspend" in (x.get("text") or "").lower() for x in rep2)

    # Explicit "deny" still works while suspended so operators can clear requests safely.
    r_deny = client.post(f"/api/approvals/{live_id}", json={"decision": "deny"}, headers=headers)
    assert r_deny.status_code == 200
    assert store.get(live_id)["status"] == "deny"


def test_scheduler_cockpit_telegram_and_cli_unify_one_approval(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _settings(tmp_path)
    settings.telegram.enabled = True
    settings.telegram.allow_users = [101]
    monkeypatch.setenv(settings.telegram.token_env, "123456:FAKE_TELEGRAM_TOKEN")
    monkeypatch.setenv("ATLAS_CONFIG", str(tmp_path / "atlas.toml"))
    monkeypatch.setenv("ATLAS_STATE_DIR", str(settings.state_dir))
    monkeypatch.setenv("ATLAS_WORKSPACE", str(settings.workspace))
    monkeypatch.setattr(scheduler, "deliver", lambda *_a, **_kw: True)

    broker = ApprovalBroker(settings=settings, timeout=5, allow_mutations=("web", "telegram"))
    _, client, headers = _auth_client(settings, monkeypatch, broker=broker)
    tg_app = build_application(settings, broker=broker)
    pending_cmd = _tg_find_handler(tg_app, "pending")
    approve_cmd = _tg_find_handler(tg_app, "approve")

    wait_result: list[bool] = []
    done = threading.Event()

    def run_confirm() -> None:
        ok = scheduler.job_confirm(
            settings,
            Confirmation(
                tool="shell_run",
                question="Run nightly command?",
                args={"command": "echo nightly"},
                reason="nightly run",
            ),
            job_name="nightly",
            broker=broker,
        )
        wait_result.append(ok)
        done.set()

    th = threading.Thread(target=run_confirm, daemon=True)
    th.start()

    # Wait briefly for pending row to appear across surfaces.
    aid = None
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        jobs_list = client.get("/api/approvals", headers=headers).json()["jobs"]
        if jobs_list:
            aid = jobs_list[0]["id"]
            break
        time.sleep(0.01)
    assert aid is not None

    # Visible in Telegram `/pending` and CLI `atlas approvals list`.
    upd_p, rep_p = _tg_make_update()
    asyncio.run(pending_cmd(upd_p, SimpleNamespace(args=[])))
    assert any(aid in (x.get("text") or "") for x in rep_p)

    cli_list = CliRunner().invoke(cli.app, ["approvals", "list"])
    assert cli_list.exit_code == 0
    assert aid in cli_list.output

    # Approve via Telegram `/approve` -> immediately unblocks scheduler + removes everywhere.
    upd_a, _rep_a = _tg_make_update()
    asyncio.run(approve_cmd(upd_a, SimpleNamespace(args=[aid])))
    assert done.wait(timeout=3)
    assert wait_result == [True]

    # Second resolution from web cockpit fails closed with 409 Conflict.
    r_dup = client.post(f"/api/approvals/{aid}", json={"decision": "deny"}, headers=headers)
    assert r_dup.status_code == 409
    assert client.get("/api/approvals", headers=headers).json()["jobs"] == []


def test_supervised_service_wires_shared_broker_and_connectors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _settings(tmp_path)
    settings.telegram.enabled = True
    settings.telegram.allow_users = [101]
    seen: dict[str, object] = {"connectors": 0}
    web_ready = threading.Event()
    sched_ready = threading.Event()
    tg_ready = threading.Event()
    conn_ready = threading.Event()

    def fake_web(s: Settings, *, broker=None) -> None:
        seen["web_broker"] = broker
        web_ready.set()
        assert sched_ready.wait(timeout=3)
        assert tg_ready.wait(timeout=3)
        assert conn_ready.wait(timeout=3)

        # Raise a Telegram approval in the shared broker and verify cockpit sees + resolves it.
        app = build_app(s, broker=broker)
        monkeypatch.setenv(s.web.token_env, "svc-secret")
        client = TestClient(app, base_url="http://127.0.0.1:8765")
        headers = {"Authorization": f"Bearer {app.state.auth.token}"}

        asked = threading.Event()
        tg_out: list[bool] = []
        tg_done = threading.Event()

        def ask_from_tg() -> None:
            tg_out.append(
                broker.decide(
                    "telegram",
                    Confirmation(
                        tool="shell_run",
                        question="Run date?",
                        args={"command": "date"},
                        reason="check date",
                        session_id="tg-s1",
                    ),
                    requester="101",
                    on_wait=lambda waiting, *_: asked.set() if waiting else None,
                )
            )
            tg_done.set()

        t = threading.Thread(target=ask_from_tg, daemon=True)
        t.start()
        assert asked.wait(timeout=3)
        live = client.get("/api/approvals", headers=headers).json()["live"]
        assert len(live) == 1
        r = client.post(f"/api/approvals/{live[0]['id']}", json={"decision": "allow"}, headers=headers)
        assert r.status_code == 200
        assert tg_done.wait(timeout=3)
        assert tg_out == [True]
        raise KeyboardInterrupt

    def fake_scheduler(s: Settings, stop: threading.Event, *, broker=None) -> None:
        seen["scheduler_broker"] = broker
        sched_ready.set()
        stop.wait(timeout=3)

    def fake_telegram(s: Settings, stop: threading.Event, *, broker=None) -> None:
        seen["telegram_broker"] = broker
        tg_ready.set()
        stop.wait(timeout=3)

    def fake_connector(s: Settings, stop: threading.Event) -> None:
        seen["connectors"] = int(seen["connectors"]) + 1
        conn_ready.set()
        stop.wait(timeout=3)

    code = run_service(
        settings,
        web_fn=fake_web,
        scheduler_fn=fake_scheduler,
        telegram_fn=fake_telegram,
        connector_check_fn=fake_connector,
        notify_fn=lambda _t, _b: True,
        connector_interval=0.05,
        euid=501,
    )
    assert code == 0
    assert seen["web_broker"] is not None
    assert seen["web_broker"] is seen["scheduler_broker"]
    assert seen["web_broker"] is seen["telegram_broker"]
    assert getattr(seen["web_broker"], "store").db_path == settings.state_dir / "approvals.db"
    assert int(seen["connectors"]) >= 1


def test_macos_service_restart_and_suspension_persistence_across_restarts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _settings(tmp_path)
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    uid = os.getuid()
    runner = _FakeLaunchd(uid=uid)

    install_notes = install_service(
        settings,
        runner=runner,
        home=fake_home,
        executable="/usr/bin/python3",
        platform_name="darwin",
        euid=max(1, uid),
        uid=uid,
    )
    assert install_notes is not None
    plist = plist_path(fake_home)
    assert plist.is_file()
    raw = plistlib.loads(plist.read_bytes())
    assert raw["Label"] == LABEL
    assert raw["RunAtLoad"] is True
    assert raw["KeepAlive"] == {"SuccessfulExit": False}

    # Pre-restart state: one interrupted running task, one queued task, and one pending approval.
    task_store = TaskStore(settings)
    t_running = task_store.start(task_store.propose("Stale run", "should recover").id)
    with closing(sqlite3.connect(settings.tasks_db)) as conn:
        row = json.loads(conn.execute("SELECT data FROM tasks WHERE id = ?", (t_running.id,)).fetchone()[0])
        row["state"] = "running"
        conn.execute("UPDATE tasks SET data = ? WHERE id = ?", (json.dumps(row), t_running.id))
        conn.commit()
    t_queued = task_store.start(task_store.propose("Queued run", "should stay stopped").id)
    pending_id = job_approvals.request(settings, "shell_run", {"command": "echo 1"}, "before suspend", 60, job_name="j1")

    suspend(settings, "operator paused", by="terminal")
    status_text = service_status(settings, runner=runner, home=fake_home, platform_name="darwin", uid=uid)
    assert "suspended" in status_text.lower()
    assert "operator paused" in status_text

    # Simulate process/machine restart while suspended: scheduler & connectors & queued tasks MUST NOT execute.
    work_calls: list[str] = []

    def should_not_run_scheduler(s: Settings, stop: threading.Event, *, broker=None) -> None:
        work_calls.append("scheduler")
        stop.wait(timeout=0.5)

    def should_not_run_connector(s: Settings, stop: threading.Event) -> None:
        work_calls.append("connector")

    def restarting_web(s: Settings, *, broker=None) -> None:
        app = build_app(s, broker=broker)
        assert is_suspended(s) is True
        # Recovered running task is stopped; queued task is stopped (never starts while suspended).
        assert task_store.get(t_running.id).state == "stopped"
        assert task_store.get(t_queued.id).state == "stopped"
        monkeypatch.setenv(s.web.token_env, "restart-secret")
        client = TestClient(app, base_url="http://127.0.0.1:8765")
        headers = {"Authorization": f"Bearer {app.state.auth.token}"}
        # Post-restart approval grant while suspended is still refused.
        r = client.post(f"/api/approvals/{pending_id}", json={"decision": "allow"}, headers=headers)
        assert r.status_code == 423
        raise KeyboardInterrupt

    code = run_service(
        settings,
        web_fn=restarting_web,
        scheduler_fn=should_not_run_scheduler,
        connector_check_fn=should_not_run_connector,
        notify_fn=lambda _t, _b: True,
        connector_interval=0.05,
        euid=501,
    )
    assert code == 0
    assert work_calls == []
    assert is_suspended(settings) is True

    # Explicitly resuming clears suspension.
    resume(settings, "resumed by operator", by="terminal")
    assert is_suspended(settings) is False

    uninstall_service(settings, runner=runner, home=fake_home, platform_name="darwin", uid=uid)
    assert not plist.exists()
    assert f"gui/{uid}/{LABEL}" not in runner.loaded


def test_e1_offboarding_service_hook_stops_unloads_and_verifies_removal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _settings(tmp_path)
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    uid = os.getuid()
    runner = _FakeLaunchd(uid=uid)

    install_service(
        settings,
        runner=runner,
        home=fake_home,
        executable="/usr/bin/python3",
        platform_name="darwin",
        euid=max(1, uid),
        uid=uid,
    )
    plist = plist_path(fake_home)
    assert plist.is_file()
    assert read_manifest(settings) is not None

    # Populate unified approval store with sensitive data to verify scrubbed export + wipe.
    aid = job_approvals.request(
        settings,
        "web_fetch",
        {"url": "https://user:pw@example.com/hook?token=secret123"},
        "offboard export test",
        60,
        job_name="daily",
    )
    assert (settings.state_dir / "approvals.db").is_file()

    # 1. Negative test: if launchctl fails to unload (service stays loaded), offboarding halts before wipe.
    stuck_runner = _FakeLaunchd(uid=uid, stick_loaded=True)
    stuck_runner.loaded = set(runner.loaded)
    plan_stuck = build_plan(settings)
    plan_stuck["key_names"] = []
    res_stuck = run_offboard(
        settings,
        plan_stuck,
        hooks=single_install_hooks(settings, runner=stuck_runner, home=fake_home, platform_name="darwin"),
        key_tester=lambda _name: (401, "ok"),
        port_checker=lambda _h, _p: False,
        process_finder=lambda _plan: [],
        shell_rc_files=[],
        scheduler_reader=lambda: {"crontab": "", "atq": ""},
    )
    assert res_stuck.ok is False
    assert "still has" in res_stuck.detail.lower() or "unload" in res_stuck.detail.lower() or "launchd" in res_stuck.detail.lower()
    assert (settings.state_dir / "approvals.db").is_file()  # not wiped when Step 1 stops early

    # 2. Clean run with real SingleInstallServiceHook unloads, deletes plist, wipes approvals.db, verifies nothing left.
    # Reset partial in-progress offboarding plan cleanly for a fresh run on a clean runner.
    hook = SingleInstallServiceHook(settings, runner=runner, home=fake_home, platform_name="darwin")
    plan = build_plan(settings)
    plan["key_names"] = []
    res = run_offboard(
        settings,
        plan,
        hooks=single_install_hooks(settings, runner=runner, home=fake_home, platform_name="darwin"),
        key_tester=lambda _name: (401, "ok"),
        port_checker=lambda _h, _p: False,
        process_finder=lambda _plan: [],
        shell_rc_files=[],
        scheduler_reader=lambda: {"crontab": "", "atq": ""},
    )
    assert res.ok is True, res.detail
    assert not plist.exists()
    assert f"gui/{uid}/{LABEL}" not in runner.loaded
    assert hook.verify_removed({}).ok is True
    assert not (settings.state_dir / "approvals.db").exists()
    assert ["launchctl", "bootout", f"gui/{uid}/{LABEL}"] in runner.calls
    assert ["launchctl", "print", f"gui/{uid}/{LABEL}"] in runner.calls


def test_offboard_service_hook_orphan_cleanup_all_platforms(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from atlas.service.common import TASK_NAME, UNIT_NAME

    settings = _settings(tmp_path)
    uid = os.getuid()

    # 1. darwin with platform_name=None (imports effective_platform cleanly) + orphaned entry needing retry bootout.
    monkeypatch.setattr("atlas.platform.base.effective_platform", lambda: "darwin")
    bootout_count = {"n": 0}
    darwin_loaded = {"yes": True}

    def darwin_orphan_runner(argv: list[str]) -> tuple[int, str]:
        if argv[:2] == ["launchctl", "bootout"]:
            bootout_count["n"] += 1
            darwin_loaded["yes"] = False
            return 0, ""
        if argv[:2] == ["launchctl", "print"]:
            return (0, "loaded") if darwin_loaded["yes"] else (3, f"Could not find service gui/{uid}/{LABEL}")
        return 0, ""

    res_darwin = SingleInstallServiceHook(
        settings, runner=darwin_orphan_runner, home=tmp_path / "h1", platform_name=None
    ).stop_and_unload({})
    assert res_darwin.ok is True, res_darwin.detail
    assert bootout_count["n"] == 1

    # 2. linux orphan cleanup runs systemctl --user disable --now on orphaned active unit.
    linux_disables = {"n": 0}
    linux_active = {"yes": True}

    def linux_orphan_runner(argv: list[str]) -> tuple[int, str]:
        if argv[:4] == ["systemctl", "--user", "disable", "--now"] and argv[4] == UNIT_NAME:
            linux_disables["n"] += 1
            linux_active["yes"] = False
            return 0, ""
        if argv[:3] == ["systemctl", "--user", "is-active"]:
            return (0, "active") if linux_active["yes"] else (3, "inactive")
        if argv[:3] == ["systemctl", "--user", "is-enabled"]:
            return (0, "enabled") if linux_active["yes"] else (1, "disabled")
        return 0, ""

    res_linux = SingleInstallServiceHook(
        settings, runner=linux_orphan_runner, home=tmp_path / "h2", platform_name="linux"
    ).stop_and_unload({})
    assert res_linux.ok is True, res_linux.detail
    assert linux_disables["n"] == 1

    # 3. win32 orphan cleanup runs schtasks /End and /Delete when task stays registered.
    win_deletes = {"n": 0}
    win_registered = {"yes": True}

    def win_orphan_runner(argv: list[str]) -> tuple[int, str]:
        if argv[:2] == ["schtasks", "/Delete"] and TASK_NAME in argv:
            win_deletes["n"] += 1
            win_registered["yes"] = False
            return 0, ""
        if argv[:2] == ["schtasks", "/Query"] and TASK_NAME in argv:
            return (0, f"TaskName: \\{TASK_NAME}") if win_registered["yes"] else (1, "ERROR: The system cannot find the file specified.")
        return 0, ""

    res_win = SingleInstallServiceHook(
        settings, runner=win_orphan_runner, home=tmp_path / "h3", platform_name="win32"
    ).stop_and_unload({})
    assert res_win.ok is True, res_win.detail
    assert win_deletes["n"] == 1


def test_legacy_json_migration_directly_into_resolve_and_request(tmp_path: Path) -> None:
    from atlas.approvals import ApprovalStore

    future = time.time() + 120.0
    # Case 1: first call is ApprovalStore.resolve() directly against legacy JSON without reading first.
    s1 = _settings(tmp_path / "case1")
    legacy1 = s1.state_dir / "job_approvals.json"
    legacy1.write_text(
        json.dumps([
            {
                "id": "leg-res-1",
                "tool": "shell_run",
                "args": {"command": "echo legacy"},
                "reason": "migrated resolve",
                "created": time.time(),
                "expires": future,
                "status": "pending",
                "job_name": "nightly",
            }
        ]),
        encoding="utf-8",
    )
    ok, msg, rec = ApprovalStore(s1).resolve("leg-res-1", "allow", decided_by="cli")
    assert ok is True, msg
    assert rec is not None and rec["status"] == "allow"
    assert json.loads(legacy1.read_text(encoding="utf-8")) == []

    # Case 2: first call is job_approvals.request() directly against legacy JSON without reading first.
    s2 = _settings(tmp_path / "case2")
    legacy2 = s2.state_dir / "job_approvals.json"
    legacy2.write_text(
        json.dumps([
            {
                "id": "leg-req-1",
                "tool": "shell_run",
                "args": {"command": "echo old"},
                "reason": "old pending",
                "created": time.time(),
                "expires": future,
                "status": "pending",
            }
        ]),
        encoding="utf-8",
    )
    new_id = job_approvals.request(s2, "shell_run", {"command": "echo new"}, "new pending", 60)
    pending_ids = {r["id"] for r in job_approvals.list_pending(s2)}
    assert {"leg-req-1", new_id} <= pending_ids
    assert json.loads(legacy2.read_text(encoding="utf-8")) == []


def test_damaged_legacy_json_and_unreadable_db_fail_closed_with_live_broker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from atlas.approvals import ApprovalStore, UNREADABLE

    # 1. Corrupt legacy JSON must not break live in-memory ApprovalBroker flows.
    s_bad_json = _settings(tmp_path / "bad_json")
    (s_bad_json.state_dir / "job_approvals.json").write_text("{corrupt", encoding="utf-8")
    broker = ApprovalBroker(settings=s_bad_json, timeout=2.0, allow_mutations=("web",))
    res_out: list[bool] = []
    done = threading.Event()
    th = threading.Thread(
        target=lambda: (
            res_out.append(
                broker.decide(
                    "web",
                    Confirmation(tool="shell_run", question="Run echo 1?", args={"command": "echo 1"}, reason="live"),
                    requester="r1",
                )
            ),
            done.set(),
        ),
        daemon=True,
    )
    th.start()
    aid = None
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        pending = broker.list_pending()
        if pending:
            aid = pending[0]["id"]
            break
        time.sleep(0.01)
    assert aid is not None
    ok, _msg, _rec = broker.resolve_detailed(aid, "allow", enforce_requester=False)
    assert ok is True
    assert done.wait(timeout=2.0)
    assert res_out == [True]

    # withdraw_session also tolerates UNREADABLE store cleanly.
    done2 = threading.Event()
    res2: list[bool] = []
    th2 = threading.Thread(
        target=lambda: (
            res2.append(
                broker.decide(
                    "web",
                    Confirmation(
                        tool="shell_run",
                        question="Run echo 2?",
                        args={"command": "echo 2"},
                        reason="live2",
                        session_id="sess-w",
                    ),
                )
            ),
            done2.set(),
        ),
        daemon=True,
    )
    th2.start()
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline and not broker.list_pending():
        time.sleep(0.01)
    assert broker.withdraw_session("sess-w") == 1
    assert done2.wait(timeout=2.0)
    assert res2 == [False]

    # 2. Existing DB with loose permissions whose chmod fails: create=False fails closed; create=True raises OSError.
    s_perm = _settings(tmp_path / "perm")
    aid_p = job_approvals.request(s_perm, "shell_run", {"command": "echo perm"}, "perm check", 30)
    db_path = s_perm.state_dir / "approvals.db"
    os.chmod(db_path, 0o644)
    try:
        real_chmod = os.chmod

        def fail_chmod(path, mode, *args, **kwargs):
            if Path(path) == db_path:
                raise PermissionError("chmod denied")
            return real_chmod(path, mode, *args, **kwargs)

        monkeypatch.setattr(os, "chmod", fail_chmod)
        items, ok_read = ApprovalStore(s_perm).read_pending()
        assert (items, ok_read) == ([], False)
        with pytest.raises(ValueError, match=UNREADABLE):
            job_approvals.get(s_perm, aid_p)
        with pytest.raises(PermissionError):
            ApprovalStore(s_perm).create_pending(
                surface="scheduler",
                kind="tool",
                tool="shell_run",
                args={"command": "echo 2"},
                reason="write fails",
                timeout=30,
            )
    finally:
        monkeypatch.undo()
        os.chmod(db_path, 0o600)


def test_single_approval_resolved_sse_on_withdraw_and_external_store_resolve(tmp_path: Path) -> None:
    from atlas.approvals import subscribe_store

    settings = _settings(tmp_path)
    broker = ApprovalBroker(settings=settings, timeout=2.0, allow_mutations=("web",))
    events: list[tuple[str, dict, str | None]] = []
    broker.on_event = lambda kind, data, sid: events.append((kind, dict(data), sid))
    store_cb = lambda kind, data, sid: events.append((kind, dict(data), sid))
    subscribe_store(settings, store_cb)
    # 1. withdraw_session emits approval_resolved only once.
    done1 = threading.Event()
    th1 = threading.Thread(
        target=lambda: (
            broker.decide(
                "web",
                Confirmation(tool="shell_run", question="Run ls?", args={"command": "ls"}, reason="w", session_id="s1"),
            ),
            done1.set(),
        ),
        daemon=True,
    )
    th1.start()
    aid1 = None
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        pending = broker.list_pending()
        if pending:
            aid1 = pending[0]["id"]
            break
        time.sleep(0.01)
    assert aid1 is not None
    assert broker.withdraw_session("s1") == 1
    assert done1.wait(timeout=2.0)
    resolved_1 = [e for e in events if e[0] == "approval_resolved" and e[1].get("id") == aid1]
    assert len(resolved_1) == 1

    # 2. Direct external store.resolve(..., emit=True) emits approval_resolved only once.
    events.clear()
    out2: list[bool] = []
    done2 = threading.Event()
    th2 = threading.Thread(
        target=lambda: (
            out2.append(
                broker.decide(
                    "web",
                    Confirmation(tool="shell_run", question="Run pwd?", args={"command": "pwd"}, reason="ext", session_id="s2"),
                )
            ),
            done2.set(),
        ),
        daemon=True,
    )
    th2.start()
    aid2 = None
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        pending = broker.list_pending()
        if pending:
            aid2 = pending[0]["id"]
            break
        time.sleep(0.01)
    assert aid2 is not None
    assert broker.store is not None
    ok_ext, _msg, _rec = broker.store.resolve(aid2, "allow", decided_by="cli", emit=True)
    assert ok_ext is True
    assert done2.wait(timeout=2.0)
    assert out2 == [True]
    resolved_2 = [e for e in events if e[0] == "approval_resolved" and e[1].get("id") == aid2]
    assert len(resolved_2) == 1


def test_telegram_pending_and_approve_refuse_cross_chat_requester(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _settings(tmp_path)
    settings.telegram.enabled = True
    settings.telegram.allow_users = [101, 202]
    monkeypatch.setenv(settings.telegram.token_env, "123456:FAKE_TELEGRAM_TOKEN")

    broker = ApprovalBroker(settings=settings, timeout=2.0, allow_mutations=("telegram",))
    tg_app = build_application(settings, broker=broker)
    pending_cmd = _tg_find_handler(tg_app, "pending")
    approve_cmd = _tg_find_handler(tg_app, "approve")

    out: list[bool] = []
    done = threading.Event()
    th = threading.Thread(
        target=lambda: (
            out.append(
                broker.decide(
                    "telegram",
                    Confirmation(tool="shell_run", question="Run echo hi?", args={"command": "echo hi"}, reason="chat-111"),
                    requester="111",
                )
            ),
            done.set(),
        ),
        daemon=True,
    )
    th.start()
    aid = None
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        pending = broker.list_pending()
        if pending:
            aid = pending[0]["id"]
            break
        time.sleep(0.01)
    assert aid is not None

    # Different chat (202) cannot see or approve chat 111's requester-bound approval.
    upd_other_p, rep_other_p = _tg_make_update(user_id=202, chat_id=202)
    asyncio.run(pending_cmd(upd_other_p, SimpleNamespace(args=[])))
    assert all(aid not in (x.get("text") or "") for x in rep_other_p)

    upd_other_a, rep_other_a = _tg_make_update(user_id=202, chat_id=202)
    asyncio.run(approve_cmd(upd_other_a, SimpleNamespace(args=[aid])))
    assert any("no such pending approval" in (x.get("text") or "").lower() for x in rep_other_a)
    assert broker.has_local_pending(aid)

    # Owning chat (111) sees it in /pending and can approve via /approve.
    upd_own_p, rep_own_p = _tg_make_update(user_id=101, chat_id=111)
    asyncio.run(pending_cmd(upd_own_p, SimpleNamespace(args=[])))
    assert any(aid in (x.get("text") or "") for x in rep_own_p)

    upd_own_a, rep_own_a = _tg_make_update(user_id=101, chat_id=111)
    asyncio.run(approve_cmd(upd_own_a, SimpleNamespace(args=[aid])))
    assert any("approved" in (x.get("text") or "").lower() for x in rep_own_a)
    assert done.wait(timeout=2.0)
    assert out == [True]


def test_job_name_from_arg_and_extra_is_masked_in_sqlite_column(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    secret_a = "sk-" + ("a" * 24)
    secret_b = "sk-" + ("b" * 24)
    id_arg = job_approvals.request(settings, "shell_run", {"command": "echo 1"}, "arg job", 30, job_name=f"job-{secret_a}")
    id_extra = job_approvals.request(
        settings, "shell_run", {"command": "echo 2"}, "extra job", 30, extra={"job_name": f"extra-{secret_b}"}
    )

    db_path = settings.state_dir / "approvals.db"
    raw = db_path.read_bytes().decode("utf-8", errors="ignore")
    assert secret_a not in raw
    assert secret_b not in raw

    with closing(sqlite3.connect(db_path)) as conn:
        rows = {
            row[0]: (row[1], json.loads(row[2]))
            for row in conn.execute("SELECT id, job_name, data FROM approvals").fetchall()
        }
    col_a, rec_a = rows[id_arg]
    col_b, rec_b = rows[id_extra]
    assert col_a is not None and col_a == rec_a["job_name"] and secret_a not in col_a
    assert col_b is not None and col_b == rec_b["job_name"] and secret_b not in col_b


def test_emit_store_preserves_concurrent_subscriber_and_supports_unsubscribe(tmp_path: Path) -> None:
    import gc
    from atlas.approvals import subscribe_store

    settings = _settings(tmp_path)
    events2: list[str] = []
    events3: list[str] = []

    class Ephemeral:
        def cb(self, kind, data, sid):
            pass

    ephemeral = Ephemeral()
    subscribe_store(settings, ephemeral.cb)
    del ephemeral
    gc.collect()

    added = {"done": False}

    def cb2(kind, data, sid):
        events2.append(kind)

    def cb1(kind, data, sid):
        if not added["done"]:
            added["done"] = True
            subscribe_store(settings, cb2)

    subscribe_store(settings, cb1)
    unsub3 = subscribe_store(settings, lambda kind, data, sid: events3.append(kind))

    job_approvals.request(settings, "shell_run", {"command": "echo 1"}, "first", 30)
    assert callable(unsub3)
    unsub3()
    job_approvals.request(settings, "shell_run", {"command": "echo 2"}, "second", 30)

    assert "approval" in events2
    assert len(events3) == 1


def test_broker_resolve_detailed_does_not_hold_lock_across_store_io(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _settings(tmp_path)
    broker = ApprovalBroker(settings=settings, timeout=5.0, allow_mutations=("web",))
    out: list[bool] = []
    decide_done = threading.Event()
    th_decide = threading.Thread(
        target=lambda: (
            out.append(
                broker.decide(
                    "web",
                    Confirmation(tool="shell_run", question="Run echo?", args={"command": "echo ok"}, reason="lock test"),
                )
            ),
            decide_done.set(),
        ),
        daemon=True,
    )
    th_decide.start()

    aid = None
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        pending = broker.list_pending()
        if pending:
            aid = pending[0]["id"]
            break
        time.sleep(0.01)
    assert aid is not None
    assert broker.store is not None

    entered = threading.Event()
    release = threading.Event()
    real_resolve = broker.store.resolve

    def slow_resolve(*args, **kwargs):
        entered.set()
        assert release.wait(timeout=3.0)
        return real_resolve(*args, **kwargs)

    monkeypatch.setattr(broker.store, "resolve", slow_resolve)

    t1_out: list[tuple[bool, str, dict | None]] = []
    t1 = threading.Thread(
        target=lambda: t1_out.append(broker.resolve_detailed(aid, "allow", enforce_requester=False)),
        daemon=True,
    )
    t1.start()
    assert entered.wait(timeout=2.0)

    t2_done = threading.Event()
    t2_vals: list[tuple[bool, int]] = []
    t2 = threading.Thread(
        target=lambda: (
            t2_vals.append((broker.has_local_pending(aid), len(broker.list_pending()))),
            t2_done.set(),
        ),
        daemon=True,
    )
    t2.start()
    try:
        assert t2_done.wait(timeout=0.4), "broker._lock stayed held across slow store.resolve()"
        assert t2_vals and t2_vals[0][0] is True
    finally:
        release.set()
        t2.join(timeout=1.0)
        t1.join(timeout=2.0)
    assert t1_out and t1_out[0][0] is True
    assert decide_done.wait(timeout=2.0)
    assert out == [True]


def test_web_cross_process_live_approval_unreadable_returns_503(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from atlas.approvals import ApprovalStore

    settings = _settings(tmp_path)
    aid = ApprovalStore(settings).create_pending(
        surface="web",
        kind="tool",
        tool="shell_run",
        args={"command": "echo 1"},
        reason="cross process",
        timeout=60,
        live=True,
        emit=False,
    )
    web_broker = ApprovalBroker(settings=settings, timeout=5.0, allow_mutations=("web",))
    _, client, headers = _auth_client(settings, monkeypatch, broker=web_broker)
    assert web_broker.store is not None
    monkeypatch.setattr(
        web_broker.store,
        "resolve",
        lambda *args, **kwargs: (_ for _ in ()).throw(ValueError(job_approvals.UNREADABLE)),
    )
    resp = client.post(f"/api/approvals/{aid}", json={"decision": "allow"}, headers=headers)
    assert resp.status_code == 503
    assert resp.json()["detail"] == job_approvals.UNREADABLE


def test_telegram_enforces_surface_policy_on_live_approvals(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _settings(tmp_path)
    settings.telegram.enabled = True
    settings.telegram.allow_users = [101]
    settings.surfaces.allow_security = []
    settings.surfaces.allow_mutations = ["web"]
    monkeypatch.setenv(settings.telegram.token_env, "123456:FAKE_TELEGRAM_TOKEN")

    broker = ApprovalBroker(
        settings=settings,
        timeout=3.0,
        allow_mutations=("web",),
        allow_security=("web",),
    )
    tg_app = build_application(settings, broker=broker)
    pending_cmd = _tg_find_handler(tg_app, "pending")
    approve_cmd = _tg_find_handler(tg_app, "approve")
    deny_cmd = _tg_find_handler(tg_app, "deny")

    out_sec: list[bool] = []
    done_sec = threading.Event()
    out_mut: list[bool] = []
    done_mut = threading.Event()

    threading.Thread(
        target=lambda: (
            out_sec.append(
                broker.decide(
                    "web",
                    Confirmation(tool="security_ffuf", question="Scan?", args={"url": "https://example.com"}, reason="sec"),
                )
            ),
            done_sec.set(),
        ),
        daemon=True,
    ).start()
    threading.Thread(
        target=lambda: (
            out_mut.append(
                broker.decide(
                    "web",
                    Confirmation(tool="fs_write", question="Write?", args={"path": "a.txt", "content": "hi"}, reason="mut"),
                )
            ),
            done_mut.set(),
        ),
        daemon=True,
    ).start()

    ids: dict[str, str] = {}
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline and len(ids) < 2:
        for item in broker.list_pending():
            ids[item["tool"]] = item["id"]
        time.sleep(0.01)
    assert set(ids) == {"security_ffuf", "fs_write"}
    sec_id, mut_id = ids["security_ffuf"], ids["fs_write"]

    upd_p, rep_p = _tg_make_update(user_id=101, chat_id=101)
    asyncio.run(pending_cmd(upd_p, SimpleNamespace(args=[])))
    assert all(sec_id not in (x.get("text") or "") and mut_id not in (x.get("text") or "") for x in rep_p)

    upd_as, rep_as = _tg_make_update(user_id=101, chat_id=101)
    asyncio.run(approve_cmd(upd_as, SimpleNamespace(args=[sec_id])))
    assert any("cannot be allowed from telegram" in (x.get("text") or "").lower() for x in rep_as)
    assert broker.has_local_pending(sec_id)

    upd_am, rep_am = _tg_make_update(user_id=101, chat_id=101)
    asyncio.run(approve_cmd(upd_am, SimpleNamespace(args=[mut_id])))
    assert any("cannot be allowed from telegram" in (x.get("text") or "").lower() for x in rep_am)
    assert broker.has_local_pending(mut_id)

    # /deny still succeeds so operators can reject blocked approvals.
    upd_dm, rep_dm = _tg_make_update(user_id=101, chat_id=101)
    asyncio.run(deny_cmd(upd_dm, SimpleNamespace(args=[mut_id])))
    assert any("denied" in (x.get("text") or "").lower() for x in rep_dm)
    assert done_mut.wait(timeout=2.0)
    assert out_mut == [False]
    assert broker.resolve(sec_id, "deny") is True
    assert done_sec.wait(timeout=2.0)

    # When telegram IS in allow_mutations (default), web mutations can be approved via Telegram,
    # while security_* remains hidden and refused unless telegram is in allow_security.
    settings2 = _settings(tmp_path / "default_mut")
    settings2.telegram.enabled = True
    settings2.telegram.allow_users = [101]
    monkeypatch.setenv(settings2.telegram.token_env, "123456:FAKE_TELEGRAM_TOKEN")
    broker2 = ApprovalBroker(settings=settings2, timeout=3.0, allow_mutations=("web", "telegram"), allow_security=("web",))
    tg_app2 = build_application(settings2, broker=broker2)
    pending_cmd2 = _tg_find_handler(tg_app2, "pending")
    approve_cmd2 = _tg_find_handler(tg_app2, "approve")

    out_ok: list[bool] = []
    done_ok = threading.Event()
    threading.Thread(
        target=lambda: (
            out_ok.append(
                broker2.decide(
                    "web",
                    Confirmation(tool="fs_write", question="Write2?", args={"path": "b.txt", "content": "hi"}, reason="mut2"),
                )
            ),
            done_ok.set(),
        ),
        daemon=True,
    ).start()
    aid_ok = None
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        pend = broker2.list_pending()
        if pend:
            aid_ok = pend[0]["id"]
            break
        time.sleep(0.01)
    assert aid_ok is not None

    upd_p2, rep_p2 = _tg_make_update(user_id=101, chat_id=101)
    asyncio.run(pending_cmd2(upd_p2, SimpleNamespace(args=[])))
    assert any(aid_ok in (x.get("text") or "") for x in rep_p2)

    upd_a2, rep_a2 = _tg_make_update(user_id=101, chat_id=101)
    asyncio.run(approve_cmd2(upd_a2, SimpleNamespace(args=[aid_ok])))
    assert any("approved" in (x.get("text") or "").lower() for x in rep_a2)
    assert done_ok.wait(timeout=2.0)
    assert out_ok == [True]


def test_persisted_live_approval_preserves_call_id_and_requester(tmp_path: Path) -> None:
    from atlas.approvals import ApprovalStore

    settings = _settings(tmp_path)
    call_id = "call_abc12345678901234567890"
    requester = "tok_abc12345678901234567890"
    aid = ApprovalStore(settings).create_pending(
        surface="telegram",
        kind="tool",
        tool="shell_run",
        args={"command": "echo ok"},
        reason="preserve ids",
        timeout=60,
        live=True,
        call_id=call_id,
        requester=requester,
        emit=False,
    )
    rec = ApprovalStore(settings).get(aid, expire_due=True)
    assert rec is not None
    assert rec["call_id"] == call_id
    assert rec["requester"] == requester
