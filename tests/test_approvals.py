from __future__ import annotations

import pytest
import threading
import time
from pathlib import Path

from atlas.approvals import ApprovalBroker, Confirmation, format_confirmation


def _conf(tool: str = "fs_write") -> Confirmation:
    return Confirmation(tool=tool, question=f"Allow {tool}()?", args={}, reason="requires confirmation")


def _wait_pending(broker: ApprovalBroker) -> list[dict]:
    for _ in range(300):
        pending = broker.list_pending()
        if pending:
            return pending
        time.sleep(0.01)
    return []


def test_resolve_allows(tmp_path: Path) -> None:
    broker = ApprovalBroker(timeout=5, log_path=tmp_path / "a.log")
    result: dict = {}
    thread = threading.Thread(target=lambda: result.update(ok=broker.decide("web", _conf())))
    thread.start()
    pending = _wait_pending(broker)
    assert pending
    assert broker.resolve(pending[0]["id"], "allow") is True
    thread.join(timeout=5)
    assert result["ok"] is True
    assert '"decision": "allow"' in (tmp_path / "a.log").read_text()


def test_timeout_denies(tmp_path: Path) -> None:
    broker = ApprovalBroker(timeout=0.05, log_path=tmp_path / "a.log")
    assert broker.decide("web", _conf()) is False
    assert "timeout" in (tmp_path / "a.log").read_text()


def test_deny(tmp_path: Path) -> None:
    broker = ApprovalBroker(timeout=5, log_path=tmp_path / "a.log")
    result: dict = {}
    thread = threading.Thread(target=lambda: result.update(ok=broker.decide("web", _conf())))
    thread.start()
    pending = _wait_pending(broker)
    broker.resolve(pending[0]["id"], "deny")
    thread.join(timeout=5)
    assert result["ok"] is False


def test_session_grant_auto_approves_same_tool() -> None:
    broker = ApprovalBroker(timeout=5)
    result: dict = {}
    thread = threading.Thread(
        target=lambda: result.update(ok=broker.decide("web", _conf("fs_write")))
    )
    thread.start()
    pending = _wait_pending(broker)
    broker.resolve(pending[0]["id"], "session")
    thread.join(timeout=5)
    assert result["ok"] is True

    assert broker.decide("web", _conf("fs_write")) is True  # no prompt
    assert broker.list_pending() == []


def _conf_args(tool: str, args: dict) -> Confirmation:
    return Confirmation(tool=tool, question="q", args=args, reason="r")


def _decide_session(broker: ApprovalBroker, surface: str, conf: Confirmation) -> bool:
    result: dict = {}
    thread = threading.Thread(target=lambda: result.update(ok=broker.decide(surface, conf)))
    thread.start()
    pending = _wait_pending(broker)
    broker.resolve(pending[0]["id"], "session")
    thread.join(timeout=5)
    return bool(result.get("ok"))


def test_session_grant_is_args_scoped() -> None:
    broker = ApprovalBroker(timeout=5)
    assert _decide_session(broker, "web", _conf_args("fs_write", {"path": "a"})) is True
    # identical call → auto-approved
    assert broker.decide("web", _conf_args("fs_write", {"path": "a"})) is True
    # different args → prompts again
    result: dict = {}
    thread = threading.Thread(
        target=lambda: result.update(ok=broker.decide("web", _conf_args("fs_write", {"path": "b"})))
    )
    thread.start()
    pending = _wait_pending(broker)
    assert pending
    broker.resolve(pending[0]["id"], "deny")
    thread.join(timeout=5)
    assert result["ok"] is False


def test_shell_run_is_never_session_granted() -> None:
    broker = ApprovalBroker(timeout=5)
    shell = _conf_args("shell_run", {"command": "echo hi"})
    def answer(approval):
        with pytest.raises(ValueError, match="every time"):
            broker.resolve(approval.id, "session")
        assert approval.decision is None and not approval.event.is_set()
        broker.resolve(approval.id, "allow")
    assert broker.decide("web", shell, notify=answer) is True
    result: dict = {}
    thread = threading.Thread(target=lambda: result.update(ok=broker.decide("web", shell)))
    thread.start()
    pending = _wait_pending(broker)
    assert pending  # still prompts
    broker.resolve(pending[0]["id"], "deny")
    thread.join(timeout=5)
    assert result["ok"] is False


def test_approval_is_bound_to_requester() -> None:
    broker = ApprovalBroker(timeout=5)
    conf = _conf("fs_write")
    result: dict = {}
    thread = threading.Thread(
        target=lambda: result.update(ok=broker.decide("telegram", conf, requester="111"))
    )
    thread.start()
    pending = _wait_pending(broker)
    assert pending

    # A different requester cannot resolve it.
    assert broker.resolve(pending[0]["id"], "allow", requester="222") is False
    assert broker.list_pending()  # still pending

    # The original requester can.
    assert broker.resolve(pending[0]["id"], "allow", requester="111") is True
    thread.join(timeout=5)
    assert result["ok"] is True


def test_log_redacts_argument_values(tmp_path: Path) -> None:
    broker = ApprovalBroker(timeout=5, log_path=tmp_path / "a.log")
    conf = Confirmation(
        tool="fs_write",
        question="q",
        args={"path": "secret.txt", "content": "TOP SECRET"},
        reason="r",
    )
    result: dict = {}
    thread = threading.Thread(target=lambda: result.update(ok=broker.decide("web", conf)))
    thread.start()
    pending = _wait_pending(broker)
    broker.resolve(pending[0]["id"], "allow")
    thread.join(timeout=5)

    text = (tmp_path / "a.log").read_text()
    assert "TOP SECRET" not in text
    assert "secret.txt" not in text
    assert '"path"' in text and '"content"' in text
    assert '"args_hash"' in text


def test_security_blocked_on_surface() -> None:
    broker = ApprovalBroker(timeout=5, allow_security=())
    assert broker.decide("web", _conf("security_nuclei")) is False
    assert broker.list_pending() == []


def test_mutation_blocked_on_surface() -> None:
    broker = ApprovalBroker(timeout=5, allow_mutations=("web",))
    assert broker.decide("telegram", _conf("fs_write")) is False


def test_security_is_never_session_granted() -> None:
    broker = ApprovalBroker(timeout=5, allow_security=("web",))
    first: dict = {}
    t1 = threading.Thread(
        target=lambda: first.update(ok=broker.decide("web", _conf("security_nuclei")))
    )
    t1.start()
    pending = _wait_pending(broker)
    with pytest.raises(ValueError, match="every time"):
        broker.resolve(pending[0]["id"], "session")
    assert broker.list_pending()
    broker.resolve(pending[0]["id"], "allow")
    t1.join(timeout=5)
    assert first["ok"] is True

    # A second security call still prompts (session grants never apply to security).
    second: dict = {}
    t2 = threading.Thread(
        target=lambda: second.update(ok=broker.decide("web", _conf("security_nuclei")))
    )
    t2.start()
    pending2 = _wait_pending(broker)
    assert pending2
    broker.resolve(pending2[0]["id"], "deny")
    t2.join(timeout=5)
    assert second["ok"] is False


def test_format_confirmation_renders_fields() -> None:
    text = format_confirmation(
        Confirmation(
            tool="fs_write",
            question="q",
            args={"path": "x", "content": "y"},
            reason="requires confirmation",
        )
    )
    assert "fs_write" in text
    assert "path: x" in text and "content: y" in text
    assert "requires confirmation" in text


def test_list_pending_includes_structured_fields() -> None:
    broker = ApprovalBroker(timeout=5)
    result: dict = {}
    conf = Confirmation(tool="fs_write", question="q", args={"path": "x"}, reason="r")
    thread = threading.Thread(target=lambda: result.update(ok=broker.decide("web", conf)))
    thread.start()
    pending = _wait_pending(broker)
    assert pending[0]["tool"] == "fs_write"
    assert pending[0]["args"] == {"path": "x"}
    assert pending[0]["reason"] == "r"
    broker.resolve(pending[0]["id"], "deny")
    thread.join(timeout=5)
