"""Phase 4c section 1: desktop notifications (brief rules 7 and 8).

No test runs the real osascript or notify-send: every call goes through an
injected runner or an injected notify function.
"""
from __future__ import annotations

import logging
import time
from pathlib import Path

import pytest

from atlas.config import Settings


def _settings(tmp_path: Path) -> Settings:
    return Settings(workspace=tmp_path / "ws", state_dir=tmp_path / "state")


class _Runner:
    """A fake process runner: records argv, returns a scripted exit code."""

    def __init__(self, code: int = 0) -> None:
        self.calls: list[list[str]] = []
        self.code = code

    def __call__(self, argv):
        self.calls.append(list(argv))
        return self.code


# --- platform.notify: macOS passes text only as arguments (rule 7) ---------


def test_macos_notify_passes_text_only_as_arguments() -> None:
    from atlas.platform.notify import NOTIFY_SCRIPT, notify

    runner = _Runner()
    title = 'Task "done" & do shell script "rm -rf /" \\ ok'
    body = "one short line"
    assert notify(title, body, runner=runner, platform_name="darwin") is True
    assert len(runner.calls) == 1
    argv = runner.calls[0]
    assert argv[0] == "/usr/bin/osascript"
    assert argv[1] == "-e"
    assert argv[2] == NOTIFY_SCRIPT  # the script text is constant
    assert title not in argv[2] and body not in argv[2]
    assert argv[3] == title  # the whole title is one argument, unchanged
    assert argv[4] == body
    assert len(argv) == 5


def test_macos_notify_reports_failure() -> None:
    from atlas.platform.notify import notify

    assert notify("t", "b", runner=_Runner(code=1), platform_name="darwin") is False


def test_linux_notify_uses_notify_send_when_present(monkeypatch) -> None:
    import importlib

    notify_module = importlib.import_module("atlas.platform.notify")

    monkeypatch.setattr(notify_module.shutil, "which", lambda name: "/usr/bin/notify-send")
    runner = _Runner()
    assert notify_module.notify("Title", "Body", runner=runner, platform_name="linux") is True
    assert runner.calls == [["notify-send", "--", "Title", "Body"]]


def test_linux_notify_puts_double_dash_before_the_text(monkeypatch) -> None:
    import importlib

    notify_module = importlib.import_module("atlas.platform.notify")

    monkeypatch.setattr(notify_module.shutil, "which", lambda name: "/usr/bin/notify-send")
    runner = _Runner()
    assert notify_module.notify("--help", "Body", runner=runner, platform_name="linux") is True
    assert runner.calls == [["notify-send", "--", "--help", "Body"]]


def test_linux_notify_skips_with_one_log_line_when_absent(monkeypatch, caplog) -> None:
    import importlib

    notify_module = importlib.import_module("atlas.platform.notify")

    monkeypatch.setattr(notify_module.shutil, "which", lambda name: None)
    runner = _Runner()
    with caplog.at_level(logging.WARNING, logger="atlas"):
        assert notify_module.notify("Title", "Body", runner=runner, platform_name="linux") is False
    assert runner.calls == []
    assert len([r for r in caplog.records if "notification" in r.getMessage().lower()]) == 1


def test_windows_notify_skips_with_one_log_line(caplog) -> None:
    from atlas.platform.notify import notify

    runner = _Runner()
    with caplog.at_level(logging.WARNING, logger="atlas"):
        assert notify("Title", "Body", runner=runner, platform_name="win32") is False
    assert runner.calls == []
    assert len([r for r in caplog.records if "notification" in r.getMessage().lower()]) == 1


# --- building a notification: masked first, then cut (rule 7) ---------------


def test_notification_masks_a_secret_shaped_title() -> None:
    from atlas.notifier import build_notification
    from atlas.providers.errors import register_secret

    secret = "[REDACTED]"
    register_secret(secret)
    title, body = build_notification("Atlas: task done", f"Task done: my {secret} task")
    assert secret not in title and secret not in body
    assert "*" in body


def test_notification_is_cut_to_title_60_body_120() -> None:
    from atlas.notifier import build_notification

    title, body = build_notification("Atlas " + "x" * 10_000, "Task done: " + "y" * 10_000)
    assert len(title) == 60
    assert len(body) == 120


def test_notification_keeps_an_injection_title_as_plain_data() -> None:
    from atlas.notifier import build_notification

    nasty = '" & do shell script "echo hi" & "'
    _title, body = build_notification("Atlas: task done", f"Task done: {nasty}")
    assert nasty in body  # shown literally, as data; it only ever travels as an argument


# --- the notifier: once per event, never for the past (rule 8) --------------


def _notifier(settings, sent: list, **kwargs):
    from atlas.notifier import DesktopNotifier
    from atlas.tasks.store import TaskStore

    store = TaskStore(settings)
    notifier = DesktopNotifier(
        settings, store, notify_fn=lambda t, b: sent.append((t, b)) or True, **kwargs
    )
    return notifier, store


def _ended_task(store, title: str = "Tidy the downloads") -> str:
    task = store.propose(title, "tidy the downloads folder")
    store.update(task.id, state="done", ended=time.time())
    return task.id


def test_task_finished_notifies_once_across_ticks_and_restart(tmp_path) -> None:
    settings = _settings(tmp_path)
    sent: list = []
    notifier, store = _notifier(settings, sent)
    notifier.tick()  # the notifier starts now; anything from before is past
    _ended_task(store)
    assert notifier.tick() == 1
    assert notifier.tick() == 0
    assert len(sent) == 1
    title, body = sent[0]
    assert "done" in title
    assert "Tidy the downloads" in body

    sent2: list = []
    notifier2, _store2 = _notifier(settings, sent2)  # a restarted notifier, same store
    assert notifier2.tick() == 0
    assert sent2 == []


def test_task_ended_before_the_notifier_started_is_not_notified(tmp_path) -> None:
    settings = _settings(tmp_path)
    sent: list = []
    notifier, store = _notifier(settings, sent)
    _ended_task(store)  # ended before the first tick
    assert notifier.tick() == 0
    assert sent == []


def test_task_waiting_notifies_once_per_wait(tmp_path) -> None:
    settings = _settings(tmp_path)
    sent: list = []
    notifier, store = _notifier(settings, sent)
    notifier.tick()
    task = store.propose("Needs a decision", "decide something")
    store.update(task.id, state="waiting")
    assert notifier.tick() == 1
    assert notifier.tick() == 0
    store.update(task.id, state="running")
    notifier.tick()
    store.update(task.id, state="waiting")
    assert notifier.tick() == 1  # waiting again is a new event
    assert len(sent) == 2


def test_job_approval_waiting_notifies_once_without_its_text(tmp_path) -> None:
    from atlas.job_approvals import request as queue_request

    settings = _settings(tmp_path)
    sent: list = []
    notifier, _store = _notifier(settings, sent)
    notifier.tick()
    queue_request(settings, "shell_run", {"command": "echo SECRET-COMMAND"}, "a secret reason",
                  300.0, preview="SECRET PREVIEW")
    assert notifier.tick() == 1
    assert notifier.tick() == 0
    _title, body = sent[0]
    assert "SECRET" not in body and "shell_run" not in body


def test_job_approval_pending_before_the_start_is_not_notified(tmp_path) -> None:
    from atlas.job_approvals import request as queue_request

    settings = _settings(tmp_path)
    queue_request(settings, "shell_run", {}, "reason", 300.0)
    sent: list = []
    notifier, _store = _notifier(settings, sent)
    assert notifier.tick() == 0
    assert sent == []


def test_budget_warning_notifies_once_per_month(tmp_path) -> None:
    settings = _settings(tmp_path)
    sent: list = []
    warn = {"warn": True, "budget_usd": 20.0, "spend_usd": 17.0, "complete": True, "reached": False}
    notifier, _store = _notifier(settings, sent, budget_status_fn=lambda s: warn)
    assert notifier.tick() == 1
    assert notifier.tick() == 0
    assert len(sent) == 1


def test_suspension_notifies_once_and_again_after_resume(tmp_path) -> None:
    from atlas.lifecycle.suspension import resume, suspend

    settings = _settings(tmp_path)
    sent: list = []
    notifier, _store = _notifier(settings, sent)
    notifier.tick()
    suspend(settings, "a test suspension", by="terminal")
    assert notifier.tick() == 1
    assert notifier.tick() == 0
    resume(settings, "safe again", by="terminal")
    assert notifier.tick() == 0
    suspend(settings, "a second suspension", by="terminal")
    assert notifier.tick() == 1
    assert len(sent) == 2
    for _title, body in sent:
        assert "test suspension" not in body  # Atlas's own words only


def test_notifications_off_means_no_notifications(tmp_path) -> None:
    from atlas.config import NotificationsConfig

    settings = _settings(tmp_path)
    settings.notifications = NotificationsConfig(desktop=False)
    sent: list = []
    notifier, store = _notifier(settings, sent)
    notifier.tick()
    _ended_task(store)
    assert notifier.tick() == 0
    assert sent == []
