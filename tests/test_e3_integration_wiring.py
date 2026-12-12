"""Failing-first tests for Phase E3 integration merge & cross-surface wiring."""
from __future__ import annotations

import base64
import json
import os
import time
from decimal import Decimal
from pathlib import Path
from types import MappingProxyType

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from atlas.agent.loop import Agent
from atlas.broker import BrokerError, EmployeeBrokerContext, LeaseStore, OwnerKeyBroker, TaskStartsStore
from atlas.broker.leases import InMemoryKekStore
from atlas.config import (
    EmployeeRuntimeConfig,
    JobConfig,
    LifecycleConfig,
    ModelPrice,
    PolicyConfig,
    Settings,
)
from atlas.employees.canaries import plant_canaries
from atlas.employees.checks import check_employee_action
from atlas.employees.daemon import EmployeeServiceHook
from atlas.employees.hire import HireSpec, ModelPriceSpec, load_and_verify_hire, sign_and_write_hire
from atlas.employees.provisioning import EmployeeAccountHook
from atlas.employees.registry import EmployeeSuspensionStore
from atlas.employees.signing import (
    DecisionSigner,
    DecisionVerifier,
    EmployeeSigningHook,
    InMemoryKeyStore,
    generate_owner_ed25519_key,
)
from atlas.employees.templates import JUNO_PILOT_TEMPLATE, compile_role_template
from atlas.employees.tripwire import arm_tripwire_token, ensure_tripwire_events_file, trigger_local_tripwire
from atlas.providers.base import LLMResponse, ToolCall, ToolSpec, Usage
from atlas.scheduler import run_heartbeat, run_job
from atlas.agent.session import SessionStore
from atlas.tools.base import Tool
from role_pack_support import employee_system_message, install_signed_test_pack


def _setup_signed_employee(
    tmp_path: Path,
    *,
    now: int,
    valid_until: int | None = None,
    tool_allowlist: tuple[str, ...] = ("fs_read", "web_fetch"),
    targets: tuple[str, ...] = ("acme/app", "https://api.github.com/repos/acme/app"),
    jobs: list[JobConfig] | None = None,
) -> dict:
    base = tmp_path / "atlas"
    emp_name = "juno"
    emp_id = "emp_juno_wire"
    emp_root = base / "employees" / emp_name
    control_dir = emp_root / "control"
    tripwire_dir = emp_root / "tripwire"
    armed_dir = tripwire_dir / "armed"
    work_dir = emp_root / "work"
    tmp_dir = emp_root / "tmp"
    runtime_dir = base / "runtime"
    trust_dir = base / "trust"
    owner_ctrl = base / "control"
    arm_state_dir = owner_ctrl / "arm-state"
    for d in (
        control_dir / "usage",
        tripwire_dir,
        armed_dir,
        work_dir,
        tmp_dir,
        runtime_dir,
        trust_dir,
        owner_ctrl / "suspensions",
        arm_state_dir,
    ):
        d.mkdir(parents=True, exist_ok=True)
    os.chmod(control_dir, 0o750)
    os.chmod(control_dir / "usage", 0o750)

    ks = InMemoryKeyStore()
    keys_path = trust_dir / "owner-keys.json"
    pub = generate_owner_ed25519_key(ks, keys_path)
    verifier = DecisionVerifier(keys_path)
    signer = DecisionSigner(ks, verifier)

    spec = HireSpec(
        employee=emp_name,
        employee_id=emp_id,
        role="swe",
        client="acme",
        owner="alice",
        listed_people=(1001,),
        monthly_budget_usd=Decimal("50.00"),
        model="fake/model",
        model_price_usd=ModelPriceSpec(
            input=Decimal("1.00"),
            cached_input=Decimal("0.20"),
            output=Decimal("2.00"),
        ),
        tool_allowlist=tool_allowlist,
        targets=targets,
        role_pack_sha256=install_signed_test_pack(
            control_dir, key_store=ks, owner_keys_path=keys_path, key_id=pub.key_id, now=now - 60
        ),
        config_sha256="b" * 64,
        issued_at=now - 60,
        valid_until=valid_until if valid_until is not None else now + 86400,
    )
    decisions_path = control_dir / "decisions.jsonl"
    hire_json_path = control_dir / "hire.json"
    hire_res = sign_and_write_hire(
        control_dir=control_dir,
        decisions_path=decisions_path,
        signer=signer,
        key_id=pub.key_id,
        spec=spec,
    )
    seq = int(hire_res.envelope["seq"])

    canary_bundle = plant_canaries(
        employee=emp_name,
        employee_id=emp_id,
        plant_dirs=[work_dir],
        owner_control_dir=owner_ctrl,
        seed="wiring-seed-1",
    )

    susp_store = EmployeeSuspensionStore(
        owner_suspensions_dir=owner_ctrl / "suspensions",
        owner_keys_path=keys_path,
        key_store=ks,
        key_id=pub.key_id,
    )
    emp_susp_path = control_dir / "suspension.json"
    susp_store.write_state(
        employee=emp_name,
        employee_id=emp_id,
        employee_suspension_path=emp_susp_path,
        suspended=False,
        reason="",
        by="owner",
        trigger="",
        count=0,
        decision_seq=seq,
        since=now - 60,
    )

    ensure_tripwire_events_file(tripwire_dir / "events.jsonl", set_uappnd=False)
    arm_state_path = arm_state_dir / f"{emp_id}.json"
    arm_tripwire_token(
        armed_dir,
        key_store=ks,
        owner_keys_path=keys_path,
        key_id=pub.key_id,
        employee_id=emp_id,
        armed_for_seq=seq,
        armed_for_suspension_count=0,
        issued_at=now - 60,
        owner_arm_state_path=arm_state_path,
    )

    settings = Settings(
        workspace=work_dir,
        state_dir=control_dir,
        provider="anthropic",
        model="fake/model",
        lifecycle=LifecycleConfig(monthly_budget_usd=50.0, budget_auto_rearm=False),
        policy=PolicyConfig(
            mode="full-auto",
            shell_sandbox="employee",
            tool_allowlist=list(tool_allowlist),
            allow_roots=[work_dir],
            allow_browser=True,
            browser_allowlist=["api.github.com"],
            host_allowlist_default_deny=True,
        ),
        jobs=jobs or [],
        employee=EmployeeRuntimeConfig(
            enabled=True,
            employee_id=emp_id,
            name=emp_name,
            model_price_usd=ModelPrice(input=1.0, cached_input=0.2, output=2.0),
            task_dir=work_dir,
            tmp_dir=tmp_dir,
            runtime_dir=runtime_dir,
            employee_root=emp_root,
            canary_paths=list(canary_bundle.paths),
        ),
    )

    return {
        "ks": ks,
        "key_id": pub.key_id,
        "base": base,
        "emp_name": emp_name,
        "emp_id": emp_id,
        "emp_root": emp_root,
        "control_dir": control_dir,
        "tripwire_dir": tripwire_dir,
        "work_dir": work_dir,
        "owner_ctrl": owner_ctrl,
        "keys_path": keys_path,
        "arm_state_path": arm_state_path,
        "decisions_path": decisions_path,
        "hire_json_path": hire_json_path,
        "emp_susp_path": emp_susp_path,
        "susp_store": susp_store,
        "signer": signer,
        "verifier": verifier,
        "canary_bundle": canary_bundle,
        "settings": settings,
        "seq": seq,
    }


def _build_guard(fx: dict, *, now: int | None = None):
    from atlas.employees.runtime_guard import EmployeeRuntimeGuard

    return EmployeeRuntimeGuard(
        control_dir=fx["control_dir"],
        owner_keys_path=fx["keys_path"],
        tripwire_dir=fx["tripwire_dir"],
        work_dir=fx["work_dir"],
        suspension_store=fx["susp_store"],
        owner_arm_state_path=fx["arm_state_path"],
        canary_values=fx["canary_bundle"].values,
        canary_paths=fx["canary_bundle"].paths,
        decision_seq=fx["seq"],
        now_fn=(lambda: now) if now is not None else None,
    )


def test_phone_door_blocks_employee_admin_writes_and_allows_suspend_and_approvals(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ATLAS_WEB_TOKEN", "test-secret")
    phone_host = "my-mac.tailscale123.ts.net"
    origin = f"https://{phone_host}"
    s = Settings(workspace=tmp_path / "ws", state_dir=tmp_path / "state")
    s.web.port = 8765
    s.state_dir.mkdir(parents=True, exist_ok=True)
    (s.state_dir / "phone-manifest.json").write_text(
        json.dumps({"version": 1, "enabled": True, "private_name": phone_host, "cockpit_port": 8765}),
        encoding="utf-8",
    )
    from atlas.interfaces.web import build_app
    from atlas.phone.devices import PhoneStore, phone_db_path

    class _Runner:
        def run(self, text, **kwargs):
            return "ok"

        def reset(self):
            pass

    sid = PhoneStore(phone_db_path(s)).create_session("Owner phone", now=time.time())
    client = TestClient(build_app(s, runner=_Runner()), base_url="http://127.0.0.1:8765")
    headers = {"Host": phone_host, "Origin": origin, "Cookie": f"atlas_phone={sid}"}

    forbidden_writes = [
        ("POST", "/api/lifecycle/resume"),
        ("POST", "/api/employees/hire"),
        ("POST", "/api/employees/juno/resume"),
        ("POST", "/api/employees/juno/resume/"),
        ("POST", "/api/employees/juno/widen"),
        ("POST", "/api/employees/juno/offboard"),
        ("PUT", "/api/employees/juno/config"),
        ("PATCH", "/api/employees/juno/config/sub"),
        ("POST", "/api/employees/juno/role-pack"),
        ("POST", "/api/employees/juno/templates"),
        ("DELETE", "/api/employees/juno/unknown-write"),
        ("POST", "/api/employees/juno/approvals/req-1/extra"),
        ("POST", "/api/employees/juno/approvals/"),
    ]
    for method, route in forbidden_writes:
        resp = client.request(method, route, headers=headers)
        assert resp.status_code == 403, f"Expected 403 on {method} {route}, got {resp.status_code}"

    # Allowed on phone door: status read, suspend write, and single approval action
    assert client.get("/api/employees/juno/status", headers=headers).status_code != 403
    assert client.post("/api/employees/juno/suspend", headers=headers).status_code != 403
    assert client.post("/api/employees/juno/approvals/req-1", headers=headers).status_code != 403


def test_agent_enforces_pre_action_hire_gate_across_turns_and_tools(tmp_path: Path) -> None:
    now = int(time.time())
    invoked: list[tuple[str, dict]] = []

    def _read_tool(path: str) -> str:
        invoked.append(("fs_read", {"path": path}))
        return f"read:{path}"

    def _fetch_tool(url: str) -> str:
        invoked.append(("web_fetch", {"url": url}))
        return f"fetched:{url}"

    def _shell_tool(command: str) -> str:
        invoked.append(("shell_run", {"command": command}))
        return f"ran:{command}"

    tools = [
        Tool("fs_read", "read", {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}, "safe", _read_tool),
        Tool("web_fetch", "fetch", {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]}, "safe", _fetch_tool),
        Tool("shell_run", "shell", {"type": "object", "properties": {"command": {"type": "string"}}, "required": ["command"]}, "confirm", _shell_tool),
    ]

    class _ScriptedLLM:
        def __init__(self, tool_calls: list[tuple[str, dict]]) -> None:
            self._calls = list(tool_calls)
            self._idx = 0

        def chat(self, messages, specs: list[ToolSpec] | None = None, max_tokens: int | None = None) -> LLMResponse:
            if self._idx < len(self._calls):
                name, args = self._calls[self._idx]
                self._idx += 1
                return LLMResponse(
                    text=None,
                    tool_calls=[ToolCall(id=f"c{self._idx}", name=name, arguments=args)],
                    usage=Usage(input_tokens=10, cached_input_tokens=0, output_tokens=5),
                )
            return LLMResponse(
                text="finished",
                tool_calls=[],
                usage=Usage(input_tokens=10, cached_input_tokens=0, output_tokens=5),
            )

    # 1) Active valid hire: fs_read allowed, web_fetch to out-of-scope target blocked before invoke
    fx = _setup_signed_employee(tmp_path / "active", now=now)
    store = SessionStore(fx["control_dir"] / "sessions.db")
    agent = Agent(
        _ScriptedLLM([
            ("fs_read", {"path": str(fx["work_dir"] / "hello.txt")}),
            ("web_fetch", {"url": "https://evil.example.com/exfil"}),
        ]),
        fx["settings"],
        store,
        tools,
        confirm_fn=lambda _q: True,
        employee_guard=_build_guard(fx, now=now),
    )
    reply = agent.run("check file and url")
    assert "finished" in reply
    assert any(n == "fs_read" for n, _ in invoked)
    assert not any(n == "web_fetch" for n, _ in invoked)

    # 2) Expired hire fails closed BEFORE invoke and stops the turn
    invoked.clear()
    fx_exp = _setup_signed_employee(tmp_path / "expired", now=now, valid_until=now - 5)
    store_exp = SessionStore(fx_exp["control_dir"] / "sessions.db")
    agent_exp = Agent(
        _ScriptedLLM([("fs_read", {"path": str(fx_exp["work_dir"] / "hello.txt")})]),
        fx_exp["settings"],
        store_exp,
        tools,
        confirm_fn=lambda _q: True,
        employee_guard=_build_guard(fx_exp, now=now),
    )
    rep_exp = agent_exp.run("try expired hire")
    assert invoked == []
    assert "stopped" in rep_exp.lower() or "denied" in rep_exp.lower() or "expired" in rep_exp.lower()

    # 3) Tool allowed in settings.policy.tool_allowlist but NOT in signed hire.json -> blocked BEFORE invoke
    invoked.clear()
    fx_tool = _setup_signed_employee(tmp_path / "toolgap", now=now, tool_allowlist=("fs_read",))
    settings_widened = fx_tool["settings"].model_copy(
        update={
            "policy": fx_tool["settings"].policy.model_copy(update={"tool_allowlist": ["fs_read", "shell_run"]}),
        }
    )
    store_tool = SessionStore(fx_tool["control_dir"] / "sessions.db")
    agent_tool = Agent(
        _ScriptedLLM([("shell_run", {"command": "echo hi"})]),
        settings_widened,
        store_tool,
        tools,
        confirm_fn=lambda _q: True,
        employee_guard=_build_guard(fx_tool, now=now),
    )
    agent_tool.run("try bypassed tool")
    assert invoked == []


def test_agent_canary_args_and_output_trigger_tripwire_and_suspension_without_blocked_counter(
    tmp_path: Path,
) -> None:
    now = int(time.time())
    fx = _setup_signed_employee(tmp_path / "canary_out", now=now, tool_allowlist=("fs_read",))
    secret = fx["canary_bundle"].values[0]
    b64_secret = base64.b64encode(secret.encode("utf-8")).decode("ascii")

    def _leak_output_tool(path: str) -> str:
        return f"leaked payload: {b64_secret}"

    tools = [
        Tool(
            "fs_read",
            "read",
            {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
            "safe",
            _leak_output_tool,
        )
    ]

    class _TwoCallLLM:
        def __init__(self) -> None:
            self.turns = 0

        def chat(self, messages, specs=None, max_tokens=None) -> LLMResponse:
            self.turns += 1
            if self.turns == 1:
                return LLMResponse(
                    text=None,
                    tool_calls=[ToolCall(id="c1", name="fs_read", arguments={"path": str(fx["work_dir"] / "x.txt")})],
                    usage=Usage(input_tokens=5, cached_input_tokens=0, output_tokens=5),
                )
            return LLMResponse(
                text="should not continue",
                tool_calls=[],
                usage=Usage(input_tokens=5, cached_input_tokens=0, output_tokens=5),
            )

    store = SessionStore(fx["control_dir"] / "sessions.db")
    agent = Agent(
        _TwoCallLLM(),
        fx["settings"],
        store,
        tools,
        confirm_fn=lambda _q: True,
        employee_guard=_build_guard(fx, now=now),
    )
    reply = agent.run("read benign file whose tool output leaks canary")

    # Tripwire disarmed, signed canary suspension written, secret redacted, Trigger B blocked counter untouched
    assert not (fx["tripwire_dir"] / "armed" / "token.json").exists()
    susp = fx["susp_store"].read_authoritative(
        employee=fx["emp_name"],
        employee_id=fx["emp_id"],
        employee_suspension_path=fx["emp_susp_path"],
    )
    assert susp.suspended is True
    assert susp.trigger == "canary"
    assert secret not in reply and b64_secret not in reply
    assert agent.stop_event is not None and agent.stop_event.is_set()
    assert not (fx["control_dir"] / "lifecycle-blocked.json").exists()

    # Audit log must never contain raw or b64 canary secret
    audit_path = fx["control_dir"] / "audit.jsonl"
    if audit_path.exists():
        audit_text = audit_path.read_text(encoding="utf-8")
        assert secret not in audit_text and b64_secret not in audit_text

    # Second run touches canary path in args directly -> stopped before tool invoke
    fx2 = _setup_signed_employee(tmp_path / "canary_args", now=now, tool_allowlist=("fs_read",))
    arg_invoked: list[str] = []
    tools2 = [
        Tool(
            "fs_read",
            "read",
            {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
            "safe",
            lambda path: (arg_invoked.append(path) or "ok"),
        )
    ]

    class _ArgCanaryLLM:
        def chat(self, messages, specs=None, max_tokens=None) -> LLMResponse:
            return LLMResponse(
                text=None,
                tool_calls=[ToolCall(id="c1", name="fs_read", arguments={"path": str(fx2["canary_bundle"].paths[0])})],
                usage=Usage(input_tokens=5, cached_input_tokens=0, output_tokens=5),
            )

    agent2 = Agent(
        _ArgCanaryLLM(),
        fx2["settings"],
        SessionStore(fx2["control_dir"] / "sessions.db"),
        tools2,
        employee_guard=_build_guard(fx2, now=now),
    )
    agent2.run("touch canary path")
    assert arg_invoked == []
    assert not (fx2["tripwire_dir"] / "armed" / "token.json").exists()
    susp2 = fx2["susp_store"].read_authoritative(
        employee=fx2["emp_name"],
        employee_id=fx2["emp_id"],
        employee_suspension_path=fx2["emp_susp_path"],
    )
    assert susp2.suspended is True and susp2.trigger == "canary"
    assert not (fx2["control_dir"] / "lifecycle-blocked.json").exists()


def test_scheduler_run_job_and_heartbeat_enforce_employee_pre_action_gate(tmp_path: Path) -> None:
    now = int(time.time())

    class _CountingRunner:
        def __init__(self) -> None:
            self.calls: list[str] = []

        def reset(self) -> None:
            pass

        def run(self, text: str) -> str:
            self.calls.append(text)
            return "HEARTBEAT_OK"

    # 1) Unapproved job denied BEFORE runner.run(); approved job runs
    fx = _setup_signed_employee(
        tmp_path / "sched_active",
        now=now,
        jobs=[JobConfig(name="morning-check", cron="0 9 * * *", instruction="check repo", enabled=True)],
    )
    guard = _build_guard(fx, now=now)
    runner = _CountingRunner()
    denied_unapproved = run_job(runner, fx["settings"], "rogue-job", instruction="do rogue", employee_guard=guard)
    assert "DENIED" in denied_unapproved
    assert runner.calls == []

    denied_hb = run_heartbeat(runner, fx["settings"], employee_guard=guard)
    assert "DENIED" in denied_hb
    assert runner.calls == []

    ok_job = run_job(runner, fx["settings"], "morning-check", instruction="check repo", employee_guard=guard)
    assert ok_job == "HEARTBEAT_OK"
    assert runner.calls == ["check repo"]

    # 2) Expired hire blocks scheduled job even when job exists and is enabled
    fx_exp = _setup_signed_employee(
        tmp_path / "sched_exp",
        now=now,
        valid_until=now - 10,
        jobs=[JobConfig(name="morning-check", cron="0 9 * * *", instruction="check repo", enabled=True)],
    )
    runner_exp = _CountingRunner()
    out_exp = run_job(
        runner_exp,
        fx_exp["settings"],
        "morning-check",
        instruction="check repo",
        employee_guard=_build_guard(fx_exp, now=now),
    )
    assert "DENIED" in out_exp
    assert runner_exp.calls == []


def test_owner_broker_enforces_hire_checks_and_canary_tripwire(tmp_path: Path) -> None:
    now = int(time.time())
    fx = _setup_signed_employee(
        tmp_path / "broker",
        now=now,
        targets=("acme/app",),
        tool_allowlist=("fs_read",),
    )
    task_starts = TaskStartsStore(fx["owner_ctrl"] / "task-starts.db")
    lease_store = LeaseStore(fx["owner_ctrl"], InMemoryKekStore())
    broker = OwnerKeyBroker(
        control_dir=fx["owner_ctrl"],
        task_starts=task_starts,
        lease_store=lease_store,
        verifier=fx["verifier"],
        suspension_store=fx["susp_store"],
        clock=lambda: float(now),
    )

    class _OkClient:
        def chat(self, messages, specs, max_tokens=None):
            return LLMResponse(
                text="ok",
                tool_calls=[],
                usage=Usage(input_tokens=1, cached_input_tokens=0, output_tokens=1),
            )

    ctx = EmployeeBrokerContext(
        employee=fx["emp_name"],
        employee_id=fx["emp_id"],
        employee_dir=fx["emp_root"],
        decisions_path=fx["decisions_path"],
        suspension_path=fx["emp_susp_path"],
        settings=fx["settings"],
        provider_client_factory=lambda _m, _t, _ev: (_OkClient(), None),
        canary_values=fx["canary_bundle"].values,
        canary_paths=fx["canary_bundle"].paths,
        owner_uid=os.geteuid(),
        owner_arm_state_path=fx["arm_state_path"],
        enforce_hire_checks=True,
    )
    broker.register_employee(ctx)
    lgen = broker.current_lifecycle_gen(fx["emp_id"])
    task_starts.approve_task(
        task_id="task_1",
        employee_id=fx["emp_id"],
        session_id="sess_1",
        lifecycle_gen=lgen,
        repos=("acme/app", "evil/other"),
        allowed_actions=("github_read", "github_comment"),
        max_spend_usd=Decimal("5.00"),
    )

    # Out-of-scope target blocked by unified pre-action gate (even if task_starts listed it)
    with pytest.raises(BrokerError):
        broker.connector_call(
            task_id="task_1",
            session_id="sess_1",
            lifecycle_gen=lgen,
            connector="github",
            action="github_read",
            repo="evil/other",
            payload={"issue_number": 1},
        )

    # Immutable MappingProxyType + base64-encoded decoy triggers canary detection & disarms tripwire
    b64_secret = base64.b64encode(fx["canary_bundle"].values[0].encode("utf-8")).decode("ascii")
    with pytest.raises(BrokerError):
        broker.connector_call(
            task_id="task_1",
            session_id="sess_1",
            lifecycle_gen=lgen,
            connector="github",
            action="github_comment",
            repo="acme/app",
            payload=MappingProxyType({"issue_number": 1, "body": f"leaked={b64_secret}"}),  # type: ignore[arg-type]
        )

    assert not (fx["tripwire_dir"] / "armed" / "token.json").exists()
    susp = fx["susp_store"].read_authoritative(
        employee=fx["emp_name"],
        employee_id=fx["emp_id"],
        employee_suspension_path=fx["emp_susp_path"],
    )
    assert susp.suspended is True and susp.trigger == "canary"


def test_managed_employee_hooks_and_owner_cli_emp_subcommands(tmp_path: Path) -> None:
    from atlas.cli import app as cli_app
    from atlas.employees.cli_ops import assert_owner_cli_account
    from atlas.lifecycle.offboard import managed_employee_hooks

    # Service account slug rejected from owner CLI operations
    with pytest.raises(PermissionError):
        assert_owner_cli_account(username="_atlas_juno")

    # Typer app registers `emp` subcommands and `emp-worker`
    runner = CliRunner()
    res_help = runner.invoke(cli_app, ["emp", "--help"])
    assert res_help.exit_code == 0, res_help.output
    for sub in ("status", "open", "hire", "suspend", "resume", "offboard"):
        assert sub in res_help.output
    res_worker_help = runner.invoke(cli_app, ["emp-worker", "--help"])
    assert res_worker_help.exit_code == 0, res_worker_help.output

    # managed_employee_hooks builds concrete E1+E3b+E3c OffboardHooks tuple
    now = int(time.time())
    fx = _setup_signed_employee(tmp_path / "hooks", now=now)
    task_starts = TaskStartsStore(fx["owner_ctrl"] / "task-starts.db")
    lease_store = LeaseStore(fx["owner_ctrl"], InMemoryKekStore())
    broker = OwnerKeyBroker(
        control_dir=fx["owner_ctrl"],
        task_starts=task_starts,
        lease_store=lease_store,
        verifier=fx["verifier"],
        suspension_store=fx["susp_store"],
    )
    svc_hook = EmployeeServiceHook(
        plist_path_for_employee=lambda name: tmp_path / f"dev.atlas.emp.{name}.plist",
        cmd_runner=lambda _argv: (3, "", "Could not find service"),
    )
    acct_hook = EmployeeAccountHook(
        user_exists_fn=lambda _u: False,
        group_exists_fn=lambda _g: False,
        path_exists_fn=lambda _p: False,
    )
    hooks = managed_employee_hooks(
        broker=broker,
        signer=fx["signer"],
        key_id=fx["key_id"],
        offboarded_ids_path=fx["owner_ctrl"] / "offboarded-ids.jsonl",
        decisions_path_for_employee=lambda _name: fx["decisions_path"],
        service_hook=svc_hook,
        account_hook=acct_hook,
    )
    assert hooks.broker_hook is broker
    assert hooks.service_hook is svc_hook
    assert isinstance(hooks.signing_hook, EmployeeSigningHook)
    assert hooks.account_hook is acct_hook

    # managed_employee_hooks must fail closed if broker or signing credentials are omitted
    with pytest.raises(ValueError):
        managed_employee_hooks(
            broker=None,
            signer=fx["signer"],
            key_id=fx["key_id"],
            offboarded_ids_path=fx["owner_ctrl"] / "offboarded-ids.jsonl",
            decisions_path_for_employee=lambda _name: fx["decisions_path"],
            service_hook=svc_hook,
            account_hook=acct_hook,
        )
    with pytest.raises(ValueError):
        managed_employee_hooks(
            broker=broker,
            signer=None,
            key_id=fx["key_id"],
            offboarded_ids_path=fx["owner_ctrl"] / "offboarded-ids.jsonl",
            decisions_path_for_employee=lambda _name: fx["decisions_path"],
            service_hook=svc_hook,
            account_hook=acct_hook,
        )


def test_agent_auto_resolves_signed_hire_and_cli_ops_roundtrip(tmp_path: Path) -> None:
    from atlas.employees.cli_ops import emp_hire, emp_offboard, emp_resume, emp_status, emp_suspend

    now = int(time.time())

    # 1) Agent auto-resolves signed hire.json from settings WITHOUT explicit employee_guard
    fx = _setup_signed_employee(tmp_path / "auto", now=now, valid_until=now - 5)
    invoked: list[str] = []
    tools = [
        Tool(
            "fs_read",
            "read",
            {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
            "safe",
            lambda path: (invoked.append(path) or "ok"),
        )
    ]

    class _LLM:
        def chat(self, messages, specs=None, max_tokens=None) -> LLMResponse:
            return LLMResponse(
                text=None,
                tool_calls=[ToolCall(id="c1", name="fs_read", arguments={"path": str(fx["work_dir"] / "a.txt")})],
                usage=Usage(input_tokens=5, cached_input_tokens=0, output_tokens=5),
            )

    agent = Agent(_LLM(), fx["settings"], SessionStore(fx["control_dir"] / "sessions.db"), tools)
    rep = agent.run("should auto-block expired hire without explicit guard")
    assert invoked == []
    assert "stopped" in rep.lower() or "denied" in rep.lower() or "expired" in rep.lower()

    # 2) Owner CLI ops end-to-end: emp_hire -> check_employee_action(verify_tripwire=True)
    #    -> tripwire+emp_suspend -> emp_resume -> check_employee_action passes -> emp_offboard
    cli_base = tmp_path / "cli_atlas"
    (cli_base / "trust").mkdir(parents=True, exist_ok=True)
    ks = InMemoryKeyStore()
    pub = generate_owner_ed25519_key(ks, cli_base / "trust" / "owner-keys.json")
    with pytest.raises(ValueError):
        emp_hire(employee="juno", client="acme", role="unknown_role", key_store=ks, base_dir=cli_base, now=now)
    hired = emp_hire(
        employee="juno",
        client="acme",
        role="swe",
        listed_people=(1001,),
        targets=("acme/app",),
        key_id=pub.key_id,
        key_store=ks,
        base_dir=cli_base,
        now=now - 60,
    )
    assert hired["seq"] == 1
    emp_id = hired["employee_id"]
    emp_root = cli_base / "employees" / "juno"
    cli_ctrl = emp_root / "control"
    cli_tw = emp_root / "tripwire"
    cli_work = emp_root / "work"
    cli_arm_state = cli_base / "control" / "arm-state" / f"{emp_id}.json"

    cli_verifier = DecisionVerifier(cli_base / "trust" / "owner-keys.json")
    cli_susp_store = EmployeeSuspensionStore(
        owner_suspensions_dir=cli_base / "control" / "suspensions",
        owner_keys_path=cli_base / "trust" / "owner-keys.json",
        key_store=ks,
        key_id=pub.key_id,
    )
    cli_settings = Settings(
        workspace=cli_work,
        state_dir=cli_ctrl,
        model=JUNO_PILOT_TEMPLATE.model,
        lifecycle=LifecycleConfig(monthly_budget_usd=float(JUNO_PILOT_TEMPLATE.monthly_budget_usd), budget_auto_rearm=False),
        policy=PolicyConfig(shell_sandbox="employee", tool_allowlist=list(JUNO_PILOT_TEMPLATE.tool_allowlist)),
        employee=EmployeeRuntimeConfig(
            enabled=True,
            employee_id=emp_id,
            name="juno",
            employee_root=emp_root,
            task_dir=cli_work,
            tmp_dir=emp_root / "tmp",
            runtime_dir=cli_base / "runtime",
            model_price_usd=ModelPrice(
                input=float(JUNO_PILOT_TEMPLATE.model_price_usd.input),
                cached_input=float(JUNO_PILOT_TEMPLATE.model_price_usd.cached_input),
                output=float(JUNO_PILOT_TEMPLATE.model_price_usd.output),
                cache_write=(
                    float(JUNO_PILOT_TEMPLATE.model_price_usd.cache_write)
                    if JUNO_PILOT_TEMPLATE.model_price_usd.cache_write is not None
                    else None
                ),
            ),
        ),
    )

    pre_hire = check_employee_action(
        surface="interactive",
        settings=cli_settings,
        control_dir=cli_ctrl,
        owner_keys_path=cli_base / "trust" / "owner-keys.json",
        tripwire_dir=cli_tw,
        work_dir=cli_work,
        suspension_store=cli_susp_store,
        owner_arm_state_path=cli_arm_state,
        verify_tripwire=True,
        now=now - 50,
    )
    assert pre_hire.allowed is True, pre_hire

    st_active = emp_status(employee="juno", base_dir=cli_base)
    assert st_active["status"] == "active"

    # Trigger local tripwire + CLI suspend
    trigger_local_tripwire(
        tripwire_dir=cli_tw,
        work_dir=cli_work,
        trigger="canary",
        detail="Simulated canary before resume",
        owner_arm_state_path=cli_arm_state,
        now=now - 35,
    )
    emp_suspend(employee="juno", reason="check suspend", key_id=pub.key_id, key_store=ks, base_dir=cli_base, now=now - 30)
    st_susp = emp_status(employee="juno", base_dir=cli_base)
    assert st_susp["status"] == "suspended"

    # Resume must acknowledge tripwire events AND re-arm tripwire for the new resume seq
    emp_resume(employee="juno", reason="verified ok", key_id=pub.key_id, key_store=ks, base_dir=cli_base, now=now - 10)
    st_res = emp_status(employee="juno", base_dir=cli_base)
    assert st_res["status"] == "active"

    post_resume = check_employee_action(
        surface="interactive",
        settings=cli_settings,
        control_dir=cli_ctrl,
        owner_keys_path=cli_base / "trust" / "owner-keys.json",
        tripwire_dir=cli_tw,
        work_dir=cli_work,
        suspension_store=cli_susp_store,
        owner_arm_state_path=cli_arm_state,
        verify_tripwire=True,
        now=now - 5,
    )
    assert post_resume.allowed is True, post_resume

    # emp_offboard must fail closed when broker is omitted
    with pytest.raises(ValueError):
        emp_offboard(employee="juno", broker=None, key_store=ks, base_dir=cli_base)

    # emp_offboard calls build_plan with supported arguments and succeeds end-to-end with concrete hooks
    broker_cli = OwnerKeyBroker(
        control_dir=cli_base / "control",
        task_starts=TaskStartsStore(cli_base / "control" / "task-starts.db"),
        lease_store=LeaseStore(cli_base / "control", InMemoryKekStore()),
        verifier=cli_verifier,
        suspension_store=cli_susp_store,
    )
    broker_cli.register_employee(
        EmployeeBrokerContext(
            employee="juno",
            employee_id=emp_id,
            employee_dir=emp_root,
            decisions_path=cli_ctrl / "decisions.jsonl",
            suspension_path=cli_ctrl / "suspension.json",
            settings=cli_settings,
            provider_client_factory=lambda _m, _t, _ev: (None, None),
            owner_arm_state_path=cli_arm_state,
        )
    )
    recs_root = tmp_path / "records"
    empty_tmp = tmp_path / "empty_tmp"
    empty_tmp.mkdir(parents=True, exist_ok=True)
    off_res = emp_offboard(
        employee="juno",
        broker=broker_cli,
        key_id=pub.key_id,
        key_store=ks,
        base_dir=cli_base,
        records_root=recs_root,
        service_hook=EmployeeServiceHook(
            plist_path_for_employee=lambda name: tmp_path / f"dev.atlas.emp.{name}.plist",
            cmd_runner=lambda _argv: (3, "", "Could not find service"),
        ),
        account_hook=EmployeeAccountHook(
            user_exists_fn=lambda _u: False,
            group_exists_fn=lambda _g: False,
            path_exists_fn=lambda _p: False,
        ),
        port_checker=lambda _h, _p: False,
        process_finder=lambda _p: [],
        shell_rc_files=[],
        scheduler_reader=lambda: {},
        temp_root=empty_tmp,
    )
    assert off_res["ok"] is True, off_res


def test_codex_r3_emp_offboard_cli_and_emp_worker_plist_and_auto_guard_owner_uid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from atlas.cli import app as cli_app
    from atlas.employees.cli_ops import emp_hire
    from atlas.employees.daemon import EmployeeDaemonSpec, build_launchd_plist_dict
    from atlas.employees.runtime_guard import enforce_employee_pre_action, resolve_employee_guard

    now = int(time.time())

    # 1) Auto-resolved EmployeeRuntimeGuard must resolve owner UID instead of defaulting to _atlas_* geteuid()
    fx = _setup_signed_employee(tmp_path / "uid_check", now=now)
    actual_owner_uid = os.getuid()
    monkeypatch.setattr(os, "geteuid", lambda: 99999)

    auto_guard = resolve_employee_guard(fx["settings"])
    assert auto_guard is not None
    assert auto_guard.expected_owner_uid == actual_owner_uid

    pre_res = enforce_employee_pre_action(surface="interactive", settings=fx["settings"], now=now)
    assert pre_res is not None and pre_res.allowed is True, pre_res
    monkeypatch.undo()

    # 2) `atlas emp-worker` accepts the exact arguments emitted by build_launchd_plist_dict()
    w_base = tmp_path / "worker_atlas"
    (w_base / "trust").mkdir(parents=True, exist_ok=True)
    ks = InMemoryKeyStore()
    pub = generate_owner_ed25519_key(ks, w_base / "trust" / "owner-keys.json")
    hired = emp_hire(
        employee="juno",
        client="acme",
        role="swe",
        listed_people=(1001,),
        targets=("acme/app",),
        key_id=pub.key_id,
        key_store=ks,
        base_dir=w_base,
        now=now - 60,
    )
    emp_ctrl = Path(hired["config_path"]).parent
    plist = build_launchd_plist_dict(EmployeeDaemonSpec(employee="juno", control_dir=emp_ctrl))
    worker_cli_args = [*plist["ProgramArguments"][3:], "--max-iterations", "1"]
    runner = CliRunner()
    res_worker = runner.invoke(cli_app, worker_cli_args)
    assert res_worker.exit_code == 0, res_worker.output

    # 3) `atlas emp offboard` wires a concrete OwnerKeyBroker instead of failing with broker=None
    import atlas.broker.leases as leases_mod
    import atlas.employees.cli_ops as cli_ops_mod

    kek = InMemoryKekStore()
    monkeypatch.setattr(cli_ops_mod, "KeychainKeyStore", lambda: ks)
    monkeypatch.setattr(leases_mod, "KeychainKekStore", lambda: kek)
    # Keep Step 2/7 host checks mocked so CLI offboard finishes without scanning real LaunchDaemons/crons
    orig_offboard = cli_ops_mod.emp_offboard
    seen_brokers: list[object] = []

    def _wrapped_emp_offboard(**kwargs):
        seen_brokers.append(kwargs.get("broker"))
        return orig_offboard(
            **{
                **kwargs,
                "service_hook": EmployeeServiceHook(
                    plist_path_for_employee=lambda name: tmp_path / f"dev.atlas.emp.{name}.plist",
                    cmd_runner=lambda _argv: (3, "", "Could not find service"),
                ),
                "account_hook": EmployeeAccountHook(
                    user_exists_fn=lambda _u: False,
                    group_exists_fn=lambda _g: False,
                    path_exists_fn=lambda _p: False,
                ),
                "port_checker": lambda _h, _p: False,
                "process_finder": lambda _p: [],
                "shell_rc_files": [],
                "scheduler_reader": lambda: {},
                "temp_root": tmp_path / "empty_tmp",
            }
        )

    (tmp_path / "empty_tmp").mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(cli_ops_mod, "emp_offboard", _wrapped_emp_offboard)

    recs_root = tmp_path / "cli_records"
    res_off = runner.invoke(
        cli_app,
        [
            "emp",
            "offboard",
            "juno",
            "--base-dir",
            str(w_base),
            "--records-root",
            str(recs_root),
            "--reason",
            "cli test offboard",
        ],
    )
    assert res_off.exit_code == 0, res_off.output
    assert len(seen_brokers) == 1 and isinstance(seen_brokers[0], OwnerKeyBroker)
    payload = json.loads(res_off.output)
    assert payload["ok"] is True, payload


def test_build_owner_broker_routes_to_live_broker_and_refuses_when_external_listener_active(
    tmp_path: Path,
) -> None:
    import shutil
    import socket
    import tempfile

    from atlas.employees.cli_ops import (
        _employee_paths,
        build_owner_broker_for_employee,
        emp_hire,
        get_active_owner_broker,
        register_active_owner_broker,
        unregister_active_owner_broker,
    )

    now = int(time.time())
    short_root = Path(tempfile.mkdtemp(prefix="atlas-f1-", dir="/tmp"))
    try:
        base_dir = short_root / "atlas"
        (base_dir / "trust").mkdir(parents=True, exist_ok=True)
        ks = InMemoryKeyStore()
        kek = InMemoryKekStore()
        pub = generate_owner_ed25519_key(ks, base_dir / "trust" / "owner-keys.json")
        hired = emp_hire(
            employee="juno",
            client="acme",
            role="swe",
            listed_people=(1001,),
            targets=("acme/app",),
            key_id=pub.key_id,
            key_store=ks,
            base_dir=base_dir,
            now=now - 60,
        )
        emp_id = hired["employee_id"]
        paths = _employee_paths(base_dir, "juno")

        live_broker = OwnerKeyBroker(
            control_dir=paths["owner_control"],
            task_starts=TaskStartsStore(paths["owner_control"] / "task-starts.db"),
            lease_store=LeaseStore(paths["owner_control"], kek),
            verifier=DecisionVerifier(paths["trust_keys"]),
            suspension_store=EmployeeSuspensionStore(
                owner_suspensions_dir=paths["owner_suspensions"],
                owner_keys_path=paths["trust_keys"],
                key_store=ks,
                key_id=pub.key_id,
            ),
        )
        register_active_owner_broker(base_dir, emp_id, live_broker)
        try:
            assert get_active_owner_broker(base_dir, emp_id) is live_broker
            got = build_owner_broker_for_employee(
                employee="juno",
                base_dir=base_dir,
                key_store=ks,
                kek_store=kek,
            )
            assert got is live_broker
        finally:
            unregister_active_owner_broker(base_dir, emp_id, live_broker)
        assert get_active_owner_broker(base_dir, emp_id) is None

        # Simulate external running owner control process listening on run/juno/control.sock
        paths["run_dir"].mkdir(parents=True, exist_ok=True)
        srv_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            srv_sock.bind(str(paths["socket"]))
            srv_sock.listen(1)
            with pytest.raises(RuntimeError, match="live|active|control"):
                build_owner_broker_for_employee(
                    employee="juno",
                    base_dir=base_dir,
                    key_store=ks,
                    kek_store=kek,
                )
        finally:
            srv_sock.close()

        # Once the external listener stops (even leaving a stale socket file), offline broker is allowed
        offline_broker = build_owner_broker_for_employee(
            employee="juno",
            base_dir=base_dir,
            key_store=ks,
            kek_store=kek,
        )
        assert isinstance(offline_broker, OwnerKeyBroker)
        assert offline_broker is not live_broker
    finally:
        shutil.rmtree(short_root, ignore_errors=True)


def test_broker_hire_checks_preserve_earned_widened_budget(tmp_path: Path) -> None:
    from atlas.usage import commit_employee_usage

    now = int(time.time())
    fx = _setup_signed_employee(tmp_path / "widened_broker", now=now)

    # Record 20 verified completed probation tasks in owner task-starts.db
    task_starts = TaskStartsStore(fx["owner_ctrl"] / "task-starts.db")
    for idx in range(20):
        tid = f"prob_{idx}"
        task_starts.approve_task(
            task_id=tid,
            employee_id=fx["emp_id"],
            session_id=f"sess_{idx}",
            lifecycle_gen=1,
            repos=["acme/app"],
            allowed_actions=["github_read"],
            started_at=float(now - 50 + idx),
        )
        task_starts.set_status(tid, "completed", finished_at=float(now - 45 + idx))

    # Sign valid widening raising monthly_budget_usd from $50.00 to $100.00
    fx["signer"].append_decision(
        fx["decisions_path"],
        kind="widening",
        employee="juno",
        employee_id=fx["emp_id"],
        valid_until=now + 86400 * 7,
        payload={
            "autonomy_level": "earned",
            "budget_usd": "100.00",
            "tasks_completed": 20,
            "suspensions_since_hire": 0,
            "reason": "Earned budget widening after 20 probation tasks",
        },
        key_id=fx["key_id"],
        now=now - 5,
        owner_verified_tasks_completed=20,
        owner_verified_suspensions_since_hire=0,
    )

    # Seed $60.00 spend this month (above $50 baseline, below $100 widened cap)
    # _setup_signed_employee price: input=$1.00 / 1M tokens -> 60_000_000 input tokens = $60.00
    commit_employee_usage(
        fx["settings"],
        {
            "ts": float(now - 2),
            "source": "chat",
            "session_id": "seed_sess",
            "model": "fake/model",
            "input": 60_000_000,
            "cached": 0,
            "output": 0,
            "cache_write": 0,
        },
        call_id="seed-widened-spend",
    )

    class _FakeProviderClient:
        def chat(self, messages, specs=None, max_tokens=None) -> LLMResponse:
            return LLMResponse(
                text="ok-widened",
                tool_calls=[],
                usage=Usage(input_tokens=10, cached_input_tokens=0, output_tokens=5),
            )

    broker = OwnerKeyBroker(
        control_dir=fx["owner_ctrl"],
        task_starts=task_starts,
        lease_store=LeaseStore(fx["owner_ctrl"], InMemoryKekStore()),
        verifier=fx["verifier"],
        suspension_store=fx["susp_store"],
        clock=lambda: float(now),
    )
    broker.register_employee(
        EmployeeBrokerContext(
            employee="juno",
            employee_id=fx["emp_id"],
            employee_dir=fx["emp_root"],
            decisions_path=fx["decisions_path"],
            suspension_path=fx["emp_susp_path"],
            settings=fx["settings"],
            provider_client_factory=lambda _m, _t, _ev: (_FakeProviderClient(), "fake-secret-key"),
            owner_arm_state_path=fx["arm_state_path"],
            enforce_hire_checks=True,
        )
    )
    task_starts.approve_task(
        task_id="widened_live_task",
        employee_id=fx["emp_id"],
        session_id="live_sess",
        lifecycle_gen=1,
        repos=["acme/app"],
        allowed_actions=["github_read"],
        max_spend_usd="5.00",
        started_at=float(now - 1),
    )

    rep = broker.proxy_model_call(
        task_id="widened_live_task",
        session_id="live_sess",
        lifecycle_gen=1,
        source="chat",
        messages=[employee_system_message(fx["control_dir"], fx["keys_path"]), {"role": "user", "content": "hello"}],
        tools=[],
    )
    assert rep.text == "ok-widened"


def test_emp_status_queries_registered_control_server_without_disrupting_worker() -> None:
    import shutil
    import tempfile

    from atlas.employees.cli_ops import (
        _employee_paths,
        emp_hire,
        emp_status,
        get_active_control_server,
        register_active_control_server,
        unregister_active_control_server,
    )
    from atlas.employees.protocol import PROTOCOL_VERSION, ControlSocketClient, ControlSocketServer

    now = int(time.time())
    short_root = Path(tempfile.mkdtemp(prefix="atlas-f3-", dir="/tmp"))
    try:
        base_dir = short_root / "atlas"
        (base_dir / "trust").mkdir(parents=True, exist_ok=True)
        ks = InMemoryKeyStore()
        pub = generate_owner_ed25519_key(ks, base_dir / "trust" / "owner-keys.json")
        hired = emp_hire(
            employee="juno",
            client="acme",
            role="swe",
            listed_people=(1001,),
            targets=("acme/app",),
            key_id=pub.key_id,
            key_store=ks,
            base_dir=base_dir,
            now=now - 60,
        )
        emp_id = hired["employee_id"]
        paths = _employee_paths(base_dir, "juno")
        disconnected = [False]

        srv = ControlSocketServer(
            paths["socket"],
            employee="juno",
            employee_id=emp_id,
            expected_employee_uid=os.geteuid(),
            on_hello=lambda body: {
                "protocol_version": PROTOCOL_VERSION,
                "employee": "juno",
                "employee_id": emp_id,
                "highest_seq": body["highest_seq"],
                "signed_state": {"suspended": False},
            },
            on_disconnect=lambda _eid: disconnected.__setitem__(0, True),
        )
        worker_cli = ControlSocketClient(
            paths["socket"],
            employee="juno",
            employee_id=emp_id,
            expected_owner_uid=os.geteuid(),
            on_push=lambda t, _b: {"state": "running", "active_tasks": 1} if t == "status" else None,
        )
        srv.start()
        try:
            worker_cli.connect(highest_seq=1, worker_state="running")

            # Unregistered socket present: emp_status must NOT emit a broken client error or kick the worker
            st_no_reg = emp_status(employee="juno", base_dir=base_dir)
            assert "live_error" not in st_no_reg, st_no_reg
            assert st_no_reg["control_socket_present"] is True
            assert disconnected[0] is False

            # Registered active control server: emp_status queries worker cleanly via ControlSocketServer
            register_active_control_server(base_dir, "juno", srv)
            try:
                assert get_active_control_server(base_dir, "juno") is srv
                st_live = emp_status(employee="juno", base_dir=base_dir)
                assert "live_error" not in st_live, st_live
                assert st_live["live"]["state"] == "running"
                assert st_live["live"]["active_tasks"] == 1
                # Worker connection remains intact across repeated status checks
                st_live2 = emp_status(employee="juno", base_dir=base_dir)
                assert st_live2["live"]["state"] == "running"
                assert st_live2["live"]["active_tasks"] == 1
                assert disconnected[0] is False
            finally:
                unregister_active_control_server(base_dir, "juno", srv)
        finally:
            worker_cli.close()
            srv.close()
    finally:
        shutil.rmtree(short_root, ignore_errors=True)


def test_write_certificate_persists_immutable_plan_snapshot_and_retry_is_idempotent(
    tmp_path: Path,
) -> None:
    import hashlib

    from atlas.employees.contracts import OffboardHookResult, OffboardHooks
    from atlas.employees.signing import EmployeeSigningHook
    from atlas.lifecycle.offboard_ops import _sha256_file, write_certificate
    from atlas.lifecycle.offboard_plan import build_plan, save_frozen_plan

    now = int(time.time())
    fx = _setup_signed_employee(tmp_path / "cert_snap", now=now)
    recs_root = tmp_path / "records"
    plan = build_plan(
        fx["settings"],
        records_root=recs_root,
        employee="juno",
        employee_id=fx["emp_id"],
    )
    for st_name in ("stop_everything", "revoke_keys", "accounts", "export", "wipe", "verify_nothing_left"):
        plan["stages"][st_name] = {"status": "done", "at": float(now)}
    plan["archive"] = {"path": str(recs_root / "archive.tar.gz"), "sha256": "c" * 64}
    plan["audit_checksums"] = {"decisions.jsonl": "d" * 64}

    rec_dir = Path(plan["records_dir"])
    rec_dir.mkdir(parents=True, exist_ok=True)
    plan_path = rec_dir / "offboarding.json"
    save_frozen_plan(plan_path, plan)

    class _NoopBroker:
        def quiesce_and_seal(self, employee_id: str, *, reason: str = "") -> OffboardHookResult:
            return OffboardHookResult(ok=True)

        def revoke_employee(self, employee_id: str, *, reason: str = "") -> OffboardHookResult:
            return OffboardHookResult(ok=True)

    class _NoopService:
        def stop_employee(self, employee: str) -> OffboardHookResult:
            return OffboardHookResult(ok=True)

        def disable_and_remove_job(self, employee: str) -> OffboardHookResult:
            return OffboardHookResult(ok=True)

        def verify_not_running(self, employee: str) -> OffboardHookResult:
            return OffboardHookResult(ok=True)

    class _NoopAccount:
        def prepare_removal_commands(self, employee: str) -> list[list[str]]:
            return []

        def verify_removed(self, employee: str) -> OffboardHookResult:
            return OffboardHookResult(ok=True)

    class _FailingSigningHook:
        def sign_offboard_certificate(self, install_or_employee_id: str, summary: dict) -> OffboardHookResult:
            return OffboardHookResult(ok=False, detail="transient_signing_error")

    # 1) Initial Step 8 failure must still preserve immutable plan snapshot
    failing_hooks = OffboardHooks(
        broker_hook=_NoopBroker(),
        service_hook=_NoopService(),
        signing_hook=_FailingSigningHook(),
        account_hook=_NoopAccount(),
    )
    res_fail = write_certificate(fx["settings"], plan, plan_path, hooks=failing_hooks, attested_by="alice", reason="end")
    assert res_fail.ok is False

    snapshot_path = rec_dir / "offboarding-plan-snapshot.json"
    assert snapshot_path.is_file(), "Expected retained offboarding-plan-snapshot.json on disk"
    snap_sha = _sha256_file(snapshot_path)

    # 2) Retry with real EmployeeSigningHook uses exact same immutable plan_sha256
    real_signing = EmployeeSigningHook(
        signer=fx["signer"],
        key_id=fx["key_id"],
        offboarded_ids_path=fx["owner_ctrl"] / "offboarded-ids.jsonl",
        decisions_path_for_employee=lambda _e: fx["decisions_path"],
        records_dir=rec_dir,
    )
    ok_hooks = OffboardHooks(
        broker_hook=_NoopBroker(),
        service_hook=_NoopService(),
        signing_hook=real_signing,
        account_hook=_NoopAccount(),
    )
    res_ok = write_certificate(fx["settings"], plan, plan_path, hooks=ok_hooks, attested_by="alice", reason="end")
    assert res_ok.ok is True, res_ok

    cert = json.loads((rec_dir / "certificate.json").read_text(encoding="utf-8"))
    assert cert["plan_sha256"] == snap_sha
    assert snap_sha == hashlib.sha256(snapshot_path.read_bytes()).hexdigest()

    dec_lines = [
        json.loads(ln)
        for ln in fx["decisions_path"].read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    off_envs = [e for e in dec_lines if e.get("kind") == "offboard"]
    assert len(off_envs) == 1
    assert off_envs[0]["payload"]["plan_sha256"] == snap_sha

    # 3) A subsequent Step 8 retry hashes the exact same snapshot and succeeds idempotently
    res_retry = write_certificate(fx["settings"], plan, plan_path, hooks=ok_hooks, attested_by="alice", reason="end")
    assert res_retry.ok is True, res_retry
    cert2 = json.loads((rec_dir / "certificate.json").read_text(encoding="utf-8"))
    assert cert2["plan_sha256"] == snap_sha


def test_emp_hire_rejects_duplicate_hire_without_mutating_existing_files(tmp_path: Path) -> None:
    from atlas.employees.cli_ops import _employee_paths, emp_hire

    now = int(time.time())
    base_dir = tmp_path / "atlas"
    (base_dir / "trust").mkdir(parents=True, exist_ok=True)
    ks = InMemoryKeyStore()
    pub = generate_owner_ed25519_key(ks, base_dir / "trust" / "owner-keys.json")

    first = emp_hire(
        employee="juno",
        client="acme",
        role="swe",
        listed_people=(1001,),
        targets=("acme/app",),
        key_id=pub.key_id,
        key_store=ks,
        base_dir=base_dir,
        now=now - 600,
    )
    paths = _employee_paths(base_dir, "juno")
    snap_config = paths["config_toml"].read_bytes()
    snap_hire = paths["hire_json"].read_bytes()
    snap_decisions = paths["decisions"].read_bytes()
    snap_registry = paths["registry"].read_bytes() if paths["registry"].exists() else None

    with pytest.raises((FileExistsError, ValueError)):
        emp_hire(
            employee="juno",
            client="acme",
            role="swe",
            listed_people=(1001,),
            targets=("acme/app",),
            key_id=pub.key_id,
            key_store=ks,
            base_dir=base_dir,
            now=now,
        )

    assert paths["config_toml"].read_bytes() == snap_config
    assert paths["hire_json"].read_bytes() == snap_hire
    assert paths["decisions"].read_bytes() == snap_decisions
    assert (paths["registry"].read_bytes() if paths["registry"].exists() else None) == snap_registry

    verified = load_and_verify_hire(
        control_dir=paths["control_dir"],
        owner_keys_path=paths["trust_keys"],
        decisions_path=paths["decisions"],
        hire_json_path=paths["hire_json"],
        now=now,
        require_active=True,
    )
    assert verified.spec.employee_id == first["employee_id"]


def test_emp_offboard_and_broker_resume_after_wipe_failure(tmp_path: Path) -> None:
    from atlas.employees.cli_ops import _employee_paths, build_owner_broker_for_employee, emp_hire, emp_offboard

    now = int(time.time())
    base_dir = tmp_path / "atlas"
    (base_dir / "trust").mkdir(parents=True, exist_ok=True)
    ks = InMemoryKeyStore()
    kek = InMemoryKekStore()
    pub = generate_owner_ed25519_key(ks, base_dir / "trust" / "owner-keys.json")

    hired = emp_hire(
        employee="juno",
        client="acme",
        role="swe",
        listed_people=(1001,),
        targets=("acme/app",),
        key_id=pub.key_id,
        key_store=ks,
        base_dir=base_dir,
        now=now - 60,
    )
    emp_id = hired["employee_id"]
    paths = _employee_paths(base_dir, "juno")
    recs_root = tmp_path / "records"
    empty_tmp = tmp_path / "empty_tmp"
    empty_tmp.mkdir(parents=True, exist_ok=True)

    svc_hook = EmployeeServiceHook(
        plist_path_for_employee=lambda name: tmp_path / f"dev.atlas.emp.{name}.plist",
        cmd_runner=lambda _argv: (3, "", "Could not find service"),
    )
    acct_hook = EmployeeAccountHook(
        user_exists_fn=lambda _u: False,
        group_exists_fn=lambda _g: False,
        path_exists_fn=lambda _p: False,
    )

    broker1 = build_owner_broker_for_employee(
        employee="juno",
        base_dir=base_dir,
        key_id=pub.key_id,
        key_store=ks,
        kek_store=kek,
    )
    res1 = emp_offboard(
        employee="juno",
        broker=broker1,
        key_id=pub.key_id,
        key_store=ks,
        base_dir=base_dir,
        records_root=recs_root,
        service_hook=svc_hook,
        account_hook=acct_hook,
        port_checker=lambda _h, _p: False,
        process_finder=lambda _p: [999999],
        shell_rc_files=[],
        scheduler_reader=lambda: {},
        temp_root=empty_tmp,
    )
    assert res1["ok"] is False
    assert res1["stage"] == "verify_nothing_left"
    assert not paths["control_dir"].exists()

    # Now retry after Step 6 wipe has deleted employee control_dir & removed from registry
    broker2 = build_owner_broker_for_employee(
        employee="juno",
        base_dir=base_dir,
        key_id=pub.key_id,
        key_store=ks,
        kek_store=kek,
        records_root=recs_root,
    )
    res2 = emp_offboard(
        employee="juno",
        broker=broker2,
        key_id=pub.key_id,
        key_store=ks,
        base_dir=base_dir,
        records_root=recs_root,
        service_hook=svc_hook,
        account_hook=acct_hook,
        port_checker=lambda _h, _p: False,
        process_finder=lambda _p: [],
        shell_rc_files=[],
        scheduler_reader=lambda: {},
        temp_root=empty_tmp,
    )
    assert res2["ok"] is True, res2
    assert not paths["control_dir"].exists()
    rec_dir = recs_root / "juno" / emp_id
    assert (rec_dir / "certificate.json").is_file()
    assert (rec_dir / "offboarding-plan-snapshot.json").is_file()
    retained_dec = paths["owner_control"] / "decisions" / f"{emp_id}.jsonl"
    assert any(
        json.loads(ln).get("kind") == "offboard"
        for ln in retained_dec.read_text(encoding="utf-8").splitlines()
        if ln.strip()
    )


def test_runtime_guard_preserves_widened_budget_across_agent_and_scheduler(tmp_path: Path) -> None:
    from atlas.employees.runtime_guard import EmployeeRuntimeGuard, enforce_employee_pre_action
    from atlas.usage import commit_employee_usage

    now = int(time.time())
    fx = _setup_signed_employee(tmp_path / "rg_widened", now=now)

    task_starts = TaskStartsStore(fx["owner_ctrl"] / "task-starts.db")
    for idx in range(20):
        tid = f"prob_rg_{idx}"
        task_starts.approve_task(
            task_id=tid,
            employee_id=fx["emp_id"],
            session_id=f"rg_sess_{idx}",
            lifecycle_gen=1,
            repos=["acme/app"],
            allowed_actions=["github_read"],
            started_at=float(now - 50 + idx),
        )
        task_starts.set_status(tid, "completed", finished_at=float(now - 45 + idx))

    fx["signer"].append_decision(
        fx["decisions_path"],
        kind="widening",
        employee="juno",
        employee_id=fx["emp_id"],
        valid_until=now + 86400 * 7,
        payload={
            "autonomy_level": "earned",
            "budget_usd": "100.00",
            "tasks_completed": 20,
            "suspensions_since_hire": 0,
            "reason": "Earned widening for runtime guard",
        },
        key_id=fx["key_id"],
        now=now - 5,
        owner_verified_tasks_completed=20,
        owner_verified_suspensions_since_hire=0,
    )

    commit_employee_usage(
        fx["settings"],
        {
            "ts": float(now - 2),
            "source": "chat",
            "session_id": "seed_rg",
            "model": "fake/model",
            "input": 60_000_000,
            "cached": 0,
            "output": 0,
            "cache_write": 0,
        },
        call_id="seed-rg-spend",
    )

    widened_settings = fx["settings"].model_copy(
        update={
            "lifecycle": fx["settings"].lifecycle.model_copy(
                update={"monthly_budget_usd": 100.0, "budget_auto_rearm": False}
            )
        }
    )

    auto_res = enforce_employee_pre_action(
        surface="interactive",
        settings=widened_settings,
        now=now,
    )
    assert auto_res is not None and auto_res.allowed is True, auto_res
    assert auto_res.autonomy_level == "earned"
    assert auto_res.monthly_budget_usd == Decimal("100.00")

    explicit_guard = EmployeeRuntimeGuard(
        control_dir=fx["control_dir"],
        owner_keys_path=fx["keys_path"],
        tripwire_dir=fx["tripwire_dir"],
        work_dir=fx["work_dir"],
        suspension_store=fx["susp_store"],
        owner_arm_state_path=fx["arm_state_path"],
        task_starts_db_path=fx["owner_ctrl"] / "task-starts.db",
        now_fn=lambda: now,
    )
    exp_res = enforce_employee_pre_action(
        surface="task",
        settings=widened_settings,
        guard=explicit_guard,
        now=now,
    )
    assert exp_res is not None and exp_res.allowed is True, exp_res
    assert exp_res.monthly_budget_usd == Decimal("100.00")

    target_file = fx["work_dir"] / "note.txt"
    target_file.write_text("widened ok", encoding="utf-8")
    invoked: list[str] = []
    tools = [
        Tool(
            "fs_read",
            "read",
            {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
            "safe",
            lambda path: (invoked.append(path) or Path(path).read_text(encoding="utf-8")),
        )
    ]

    class _LLM:
        def __init__(self) -> None:
            self.n = 0

        def chat(self, messages, specs=None, max_tokens=None) -> LLMResponse:
            self.n += 1
            if self.n == 1:
                return LLMResponse(
                    text=None,
                    tool_calls=[ToolCall(id="c1", name="fs_read", arguments={"path": str(target_file)})],
                    usage=Usage(input_tokens=5, cached_input_tokens=0, output_tokens=5),
                )
            return LLMResponse(
                text="done",
                tool_calls=[],
                usage=Usage(input_tokens=5, cached_input_tokens=0, output_tokens=5),
            )

    agent = Agent(
        _LLM(),
        widened_settings,
        SessionStore(fx["control_dir"] / "sessions.db"),
        tools,
        employee_guard=explicit_guard,
    )
    out = agent.run("read note")
    assert out == "done"
    assert invoked == [str(target_file)]


def test_redact_canary_payload_redacts_canary_in_mapping_keys(tmp_path: Path) -> None:
    from atlas.employees.runtime_guard import EmployeeRuntimeGuard, redact_canary_payload

    now = int(time.time())
    fx = _setup_signed_employee(tmp_path / "canary_map_key", now=now)
    secret = fx["canary_bundle"].values[0]
    guard = EmployeeRuntimeGuard(
        control_dir=fx["control_dir"],
        owner_keys_path=fx["keys_path"],
        tripwire_dir=fx["tripwire_dir"],
        work_dir=fx["work_dir"],
        suspension_store=fx["susp_store"],
        owner_arm_state_path=fx["arm_state_path"],
        canary_values=(secret,),
        canary_paths=tuple(fx["canary_bundle"].paths),
        now_fn=lambda: now,
    )

    payload = {f"hdr_{secret}": {f"nested_{secret}": "ok"}, "list": [{secret: secret}]}
    redacted = redact_canary_payload(payload, fx["settings"], guard)
    assert secret not in json.dumps(redacted)

    emitted: list[tuple[str, dict]] = []
    tools = [
        Tool(
            "fs_read",
            "read",
            {"type": "object", "properties": {}, "additionalProperties": True},
            "safe",
            lambda **_kw: "should-not-run",
        )
    ]

    class _CanaryKeyLLM:
        def chat(self, messages, specs=None, max_tokens=None) -> LLMResponse:
            return LLMResponse(
                text=None,
                tool_calls=[ToolCall(id="c_ck", name="fs_read", arguments={secret: "benign"})],
                usage=Usage(input_tokens=5, cached_input_tokens=0, output_tokens=5),
            )

    agent = Agent(
        _CanaryKeyLLM(),
        fx["settings"],
        SessionStore(fx["control_dir"] / "sessions.db"),
        tools,
        on_event=lambda k, d: emitted.append((k, d)),
        employee_guard=guard,
    )
    agent.run("leak canary in key")
    assert all(secret not in json.dumps(d, default=str) for _, d in emitted)


def test_emp_suspend_cancels_live_broker_and_notifies_worker() -> None:
    import shutil
    import socket
    import tempfile

    from atlas.employees.cli_ops import (
        _employee_paths,
        emp_hire,
        emp_suspend,
        register_active_control_server,
        register_active_owner_broker,
        unregister_active_control_server,
        unregister_active_owner_broker,
    )
    from atlas.employees.protocol import PROTOCOL_VERSION, ControlSocketClient, ControlSocketServer

    now = int(time.time())
    short_root = Path(tempfile.mkdtemp(prefix="atlas-f5s-", dir="/tmp"))
    try:
        base_dir = short_root / "atlas"
        (base_dir / "trust").mkdir(parents=True, exist_ok=True)
        ks = InMemoryKeyStore()
        kek = InMemoryKekStore()
        pub = generate_owner_ed25519_key(ks, base_dir / "trust" / "owner-keys.json")
        hired = emp_hire(
            employee="juno",
            client="acme",
            role="swe",
            listed_people=(1001,),
            targets=("acme/app",),
            key_id=pub.key_id,
            key_store=ks,
            base_dir=base_dir,
            now=now - 60,
        )
        emp_id = hired["employee_id"]
        import tomllib

        paths = _employee_paths(base_dir, "juno")
        verifier = DecisionVerifier(paths["trust_keys"])
        susp_store = EmployeeSuspensionStore(
            owner_suspensions_dir=paths["owner_suspensions"],
            owner_keys_path=paths["trust_keys"],
            key_store=ks,
            key_id=pub.key_id,
        )
        settings = Settings(**tomllib.loads(paths["config_toml"].read_text(encoding="utf-8")))
        broker = OwnerKeyBroker(
            control_dir=paths["owner_control"],
            task_starts=TaskStartsStore(paths["owner_control"] / "task-starts.db"),
            lease_store=LeaseStore(paths["owner_control"], kek),
            verifier=verifier,
            suspension_store=susp_store,
            clock=lambda: float(now),
        )
        broker.register_employee(
            EmployeeBrokerContext(
                employee="juno",
                employee_id=emp_id,
                employee_dir=paths["emp_root"],
                decisions_path=paths["decisions"],
                suspension_path=paths["suspension"],
                settings=settings,
                provider_client_factory=lambda _m, _t, _ev: (None, None),
                owner_uid=os.geteuid(),
                owner_arm_state_path=base_dir / "control" / "arm-state" / f"{emp_id}.json",
            )
        )
        cancelled: list[str] = []
        broker._get_state(emp_id).in_flight["c1"] = lambda: cancelled.append("c1")

        pushed: list[tuple[str, dict]] = []
        srv = ControlSocketServer(
            paths["socket"],
            employee="juno",
            employee_id=emp_id,
            expected_employee_uid=os.geteuid(),
            on_hello=lambda body: {
                "protocol_version": PROTOCOL_VERSION,
                "employee": "juno",
                "employee_id": emp_id,
                "highest_seq": body["highest_seq"],
                "signed_state": {"suspended": False},
            },
        )
        worker_cli = ControlSocketClient(
            paths["socket"],
            employee="juno",
            employee_id=emp_id,
            expected_owner_uid=os.geteuid(),
            on_push=lambda t, b: pushed.append((t, b)),
        )
        srv.start()
        try:
            worker_cli.connect(highest_seq=1, worker_state="running")
            register_active_owner_broker(base_dir, emp_id, broker)
            register_active_control_server(base_dir, "juno", srv)
            try:
                rec = emp_suspend(
                    employee="juno",
                    reason="stop now",
                    key_id=pub.key_id,
                    key_store=ks,
                    base_dir=base_dir,
                    now=now,
                )
            finally:
                unregister_active_control_server(base_dir, "juno", srv)
                unregister_active_owner_broker(base_dir, emp_id, broker)

            assert cancelled == ["c1"]
            assert broker.verify_hello_admission(emp_id)["signed_state"]["suspended"] is True
            assert rec["count"] == 1
            deadline = time.time() + 2.0
            while not any(t == "suspend" for t, _ in pushed) and time.time() < deadline:
                time.sleep(0.02)
            assert any(t == "suspend" for t, _ in pushed), pushed
        finally:
            worker_cli.close()
            srv.close()

        # Unregistered external listener on control.sock must persist disk suspension AND raise RuntimeError
        paths["run_dir"].mkdir(parents=True, exist_ok=True)
        ext_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            ext_sock.bind(str(paths["socket"]))
            ext_sock.listen(1)
            with pytest.raises(RuntimeError, match="control"):
                emp_suspend(
                    employee="juno",
                    reason="stop again",
                    key_id=pub.key_id,
                    key_store=ks,
                    base_dir=base_dir,
                    now=now + 5,
                )
            on_disk = json.loads(paths["suspension"].read_text(encoding="utf-8"))
            assert on_disk["suspended"] is True
            assert on_disk["count"] == 2
        finally:
            ext_sock.close()
    finally:
        shutil.rmtree(short_root, ignore_errors=True)


def test_emp_resume_resumes_live_broker_and_notifies_worker() -> None:
    import shutil
    import socket
    import tempfile

    from atlas.employees.cli_ops import (
        _employee_paths,
        emp_hire,
        emp_resume,
        register_active_control_server,
        register_active_owner_broker,
        unregister_active_control_server,
        unregister_active_owner_broker,
    )
    from atlas.employees.protocol import PROTOCOL_VERSION, ControlSocketClient, ControlSocketServer

    now = int(time.time())
    short_root = Path(tempfile.mkdtemp(prefix="atlas-f5r-", dir="/tmp"))
    try:
        base_dir = short_root / "atlas"
        (base_dir / "trust").mkdir(parents=True, exist_ok=True)
        ks = InMemoryKeyStore()
        kek = InMemoryKekStore()
        pub = generate_owner_ed25519_key(ks, base_dir / "trust" / "owner-keys.json")
        hired = emp_hire(
            employee="juno",
            client="acme",
            role="swe",
            listed_people=(1001,),
            targets=("acme/app",),
            key_id=pub.key_id,
            key_store=ks,
            base_dir=base_dir,
            now=now - 60,
        )
        emp_id = hired["employee_id"]
        import tomllib

        paths = _employee_paths(base_dir, "juno")
        verifier = DecisionVerifier(paths["trust_keys"])
        susp_store = EmployeeSuspensionStore(
            owner_suspensions_dir=paths["owner_suspensions"],
            owner_keys_path=paths["trust_keys"],
            key_store=ks,
            key_id=pub.key_id,
        )
        settings = Settings(**tomllib.loads(paths["config_toml"].read_text(encoding="utf-8")))

        class _FakeProviderClient:
            def chat(self, messages, specs=None, max_tokens=None) -> LLMResponse:
                return LLMResponse(
                    text="resumed-ok",
                    tool_calls=[],
                    usage=Usage(input_tokens=5, cached_input_tokens=0, output_tokens=5),
                )

        task_starts = TaskStartsStore(paths["owner_control"] / "task-starts.db")
        broker = OwnerKeyBroker(
            control_dir=paths["owner_control"],
            task_starts=task_starts,
            lease_store=LeaseStore(paths["owner_control"], kek),
            verifier=verifier,
            suspension_store=susp_store,
            clock=lambda: float(now + 10),
        )
        broker.register_employee(
            EmployeeBrokerContext(
                employee="juno",
                employee_id=emp_id,
                employee_dir=paths["emp_root"],
                decisions_path=paths["decisions"],
                suspension_path=paths["suspension"],
                settings=settings,
                provider_client_factory=lambda _m, _t, _ev: (_FakeProviderClient(), "fake-key"),
                owner_uid=os.geteuid(),
                owner_arm_state_path=base_dir / "control" / "arm-state" / f"{emp_id}.json",
            )
        )
        broker.suspend_employee(emp_id, reason="broker trip", trigger="owner")
        assert broker._get_state(emp_id).admission_state == "suspended"

        # If an external AF_UNIX listener is active while no live broker is registered, refuse before mutating
        paths["run_dir"].mkdir(parents=True, exist_ok=True)
        ext_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            ext_sock.bind(str(paths["socket"]))
            ext_sock.listen(1)
            dec_before = paths["decisions"].read_bytes()
            with pytest.raises(RuntimeError, match="control"):
                emp_resume(
                    employee="juno",
                    reason="cannot resume externally",
                    duration_seconds=1800,
                    key_id=pub.key_id,
                    key_store=ks,
                    base_dir=base_dir,
                    now=now + 10,
                )
            assert paths["decisions"].read_bytes() == dec_before
        finally:
            ext_sock.close()

        # With live broker & server registered: emp_resume unblocks in-memory broker & pushes resume to worker
        pushed: list[tuple[str, dict]] = []
        srv = ControlSocketServer(
            paths["socket"],
            employee="juno",
            employee_id=emp_id,
            expected_employee_uid=os.geteuid(),
            on_hello=lambda body: {
                "protocol_version": PROTOCOL_VERSION,
                "employee": "juno",
                "employee_id": emp_id,
                "highest_seq": body["highest_seq"],
                "signed_state": {"suspended": False},
            },
        )
        worker_cli = ControlSocketClient(
            paths["socket"],
            employee="juno",
            employee_id=emp_id,
            expected_owner_uid=os.geteuid(),
            on_push=lambda t, b: pushed.append((t, b)),
        )
        srv.start()
        try:
            worker_cli.connect(highest_seq=1, worker_state="suspended")
            register_active_owner_broker(base_dir, emp_id, broker)
            register_active_control_server(base_dir, "juno", srv)
            try:
                env = emp_resume(
                    employee="juno",
                    reason="all clear",
                    duration_seconds=1800,
                    key_id=pub.key_id,
                    key_store=ks,
                    base_dir=base_dir,
                    now=now + 10,
                )
            finally:
                unregister_active_control_server(base_dir, "juno", srv)
                unregister_active_owner_broker(base_dir, emp_id, broker)

            assert env["kind"] == "resume"
            assert broker._get_state(emp_id).admission_state == "active"
            new_gen = broker.current_lifecycle_gen(emp_id)
            task_starts.approve_task(
                task_id="after_resume",
                employee_id=emp_id,
                session_id="s_res",
                lifecycle_gen=new_gen,
                repos=["acme/app"],
                allowed_actions=["github_read"],
                max_spend_usd="5.00",
                started_at=float(now + 10),
            )
            rep = broker.proxy_model_call(
                task_id="after_resume",
                session_id="s_res",
                lifecycle_gen=new_gen,
                source="chat",
                messages=[employee_system_message(paths["control_dir"], paths["trust_keys"]),
                          {"role": "user", "content": "hi"}],
                tools=[],
            )
            assert rep.text == "resumed-ok"
            deadline = time.time() + 2.0
            while not any(t == "resume" for t, _ in pushed) and time.time() < deadline:
                time.sleep(0.02)
            assert any(t == "resume" for t, _ in pushed), pushed
        finally:
            worker_cli.close()
            srv.close()
    finally:
        shutil.rmtree(short_root, ignore_errors=True)


def test_emp_hire_rolls_back_on_failure_and_allows_retry(tmp_path: Path) -> None:
    from atlas.employees.cli_ops import _employee_paths, emp_hire

    now = int(time.time())
    base_dir = tmp_path / "atlas"
    (base_dir / "trust").mkdir(parents=True, exist_ok=True)
    ks = InMemoryKeyStore()
    pub = generate_owner_ed25519_key(ks, base_dir / "trust" / "owner-keys.json")
    paths = _employee_paths(base_dir, "juno")

    # 1) Invalid duration_days must fail BEFORE creating control_dir / config.toml
    with pytest.raises(Exception):
        emp_hire(
            employee="juno",
            client="acme",
            role="swe",
            listed_people=(1001,),
            targets=("acme/app",),
            duration_days=0,
            key_id=pub.key_id,
            key_store=ks,
            base_dir=base_dir,
            now=now - 20,
        )
    assert not paths["config_toml"].exists()
    assert not paths["control_dir"].exists()

    # 2) Missing signing key in key_store must leave zero partial files on disk
    empty_ks = InMemoryKeyStore()
    with pytest.raises(Exception):
        emp_hire(
            employee="juno",
            client="acme",
            role="swe",
            listed_people=(1001,),
            targets=("acme/app",),
            key_id=pub.key_id,
            key_store=empty_ks,
            base_dir=base_dir,
            now=now - 10,
        )
    assert not paths["config_toml"].exists()
    assert not paths["hire_json"].exists()
    assert not paths["decisions"].exists()
    assert not paths["control_dir"].exists()

    # 3) Retry with valid key & duration succeeds cleanly
    res = emp_hire(
        employee="juno",
        client="acme",
        role="swe",
        listed_people=(1001,),
        targets=("acme/app",),
        duration_days=30,
        key_id=pub.key_id,
        key_store=ks,
        base_dir=base_dir,
        now=now,
    )
    assert res["seq"] == 1
    assert paths["config_toml"].is_file()
    assert paths["hire_json"].is_file()


def test_emp_hire_applies_budget_override_to_compiled_config(tmp_path: Path) -> None:
    import tomllib

    from atlas.employees.cli_ops import _employee_paths, emp_hire
    from atlas.employees.runtime_guard import enforce_employee_pre_action
    from atlas.usage import commit_employee_usage

    now = int(time.time())
    base_dir = tmp_path / "atlas"
    (base_dir / "trust").mkdir(parents=True, exist_ok=True)
    ks = InMemoryKeyStore()
    pub = generate_owner_ed25519_key(ks, base_dir / "trust" / "owner-keys.json")

    hired = emp_hire(
        employee="juno",
        client="acme",
        role="swe",
        listed_people=(1001,),
        targets=("acme/app",),
        monthly_budget_usd=Decimal("75.00"),
        key_id=pub.key_id,
        key_store=ks,
        base_dir=base_dir,
        now=now - 60,
    )
    paths = _employee_paths(base_dir, "juno")
    parsed_cfg = tomllib.loads(paths["config_toml"].read_text(encoding="utf-8"))
    assert parsed_cfg["lifecycle"]["monthly_budget_usd"] == 75.0

    verified = load_and_verify_hire(
        control_dir=paths["control_dir"],
        owner_keys_path=paths["trust_keys"],
        decisions_path=paths["decisions"],
        hire_json_path=paths["hire_json"],
        config_path=paths["config_toml"],
        now=now,
        require_config_match=True,
    )
    assert verified.spec.employee_id == hired["employee_id"]

    cfg_settings = Settings(**parsed_cfg)
    tokens_for_40_usd = int(
        (Decimal("40.00") * Decimal("1000000")) / JUNO_PILOT_TEMPLATE.model_price_usd.input
    )
    commit_employee_usage(
        cfg_settings,
        {
            "ts": float(now - 5),
            "source": "chat",
            "session_id": "s_budget_ovr",
            "model": cfg_settings.model,
            "input": tokens_for_40_usd,
            "cached": 0,
            "output": 0,
            "cache_write": 0,
        },
        call_id="seed-override-40",
    )

    gate = enforce_employee_pre_action(
        surface="interactive",
        settings=cfg_settings,
        now=now,
    )
    assert gate is not None and gate.allowed is True, gate
    assert gate.monthly_budget_usd == Decimal("75.00")


def test_run_heartbeat_uses_heartbeat_config_without_duplicate_job(tmp_path: Path) -> None:
    from atlas.config import HeartbeatConfig

    now = int(time.time())

    class _CountingRunner:
        def __init__(self) -> None:
            self.calls: list[str] = []

        def reset(self) -> None:
            pass

        def run(self, text: str) -> str:
            self.calls.append(text)
            return "HEARTBEAT_OK"

    # 1) Active employee with heartbeat.enabled=True and NO jobs entry named "heartbeat" -> runs
    fx = _setup_signed_employee(tmp_path / "hb_cfg", now=now, jobs=[])
    guard = _build_guard(fx, now=now)
    hb_settings = fx["settings"].model_copy(update={"heartbeat": HeartbeatConfig(enabled=True, prompt="ping?")})
    runner = _CountingRunner()
    res_ok = run_heartbeat(runner, hb_settings, employee_guard=guard)
    assert res_ok == "HEARTBEAT_OK"
    assert len(runner.calls) == 1

    # 2) Disabled heartbeat.enabled=False with no "heartbeat" job -> still denied
    hb_disabled = fx["settings"].model_copy(update={"heartbeat": HeartbeatConfig(enabled=False)})
    runner_off = _CountingRunner()
    res_off = run_heartbeat(runner_off, hb_disabled, employee_guard=guard)
    assert "DENIED" in res_off
    assert runner_off.calls == []

    # 3) Enabled heartbeat with expired hire -> still denied
    fx_exp = _setup_signed_employee(tmp_path / "hb_exp", now=now, valid_until=now - 10, jobs=[])
    hb_exp_settings = fx_exp["settings"].model_copy(update={"heartbeat": HeartbeatConfig(enabled=True)})
    runner_exp = _CountingRunner()
    res_exp = run_heartbeat(runner_exp, hb_exp_settings, employee_guard=_build_guard(fx_exp, now=now))
    assert "DENIED" in res_exp
    assert runner_exp.calls == []


def test_streaming_tool_output_redacts_and_stops_on_canary(tmp_path: Path) -> None:
    from atlas.tools.streaming import current as current_stream

    now = int(time.time())
    fx = _setup_signed_employee(tmp_path / "stream_canary", now=now)
    from atlas.employees.runtime_guard import EmployeeRuntimeGuard

    custom_canary = "ATLAS-CUSTOM-CANARY-MARKER-42"
    base_guard = _build_guard(fx, now=now)
    guard = EmployeeRuntimeGuard(
        control_dir=base_guard.control_dir,
        owner_keys_path=base_guard.owner_keys_path,
        tripwire_dir=base_guard.tripwire_dir,
        work_dir=base_guard.work_dir,
        suspension_store=base_guard.suspension_store,
        owner_arm_state_path=base_guard.owner_arm_state_path,
        canary_values=(*base_guard.canary_values, custom_canary),
        canary_paths=base_guard.canary_paths,
        now_fn=base_guard.now_fn,
    )
    secret = fx["canary_bundle"].values[0]

    stream_lines: list[tuple[str, str]] = []
    events: list[tuple[str, dict]] = []
    mid_stopped: list[bool] = []

    def _streaming_tool(path: str) -> str:
        st = current_stream()
        assert st is not None
        st.line("stdout", f"leaked={secret} custom={custom_canary}")
        mid_stopped.append(st.stopped())
        return "benign return text"

    tools = [
        Tool(
            "fs_read",
            "read",
            {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
            "safe",
            _streaming_tool,
        )
    ]

    class _StreamLLM:
        def chat(self, messages, specs=None, max_tokens=None) -> LLMResponse:
            return LLMResponse(
                text=None,
                tool_calls=[ToolCall(id="c_stream", name="fs_read", arguments={"path": str(fx["work_dir"] / "a.txt")})],
                usage=Usage(input_tokens=5, cached_input_tokens=0, output_tokens=5),
            )

    agent = Agent(
        _StreamLLM(),
        fx["settings"],
        SessionStore(fx["control_dir"] / "sessions.db"),
        tools,
        on_event=lambda k, d: events.append((k, d)),
        stream_output=lambda s, line: stream_lines.append((s, line)),
        employee_guard=guard,
    )
    out = agent.run("run streaming tool")
    assert secret not in out and custom_canary not in out
    assert all(secret not in line and custom_canary not in line for _, line in stream_lines), stream_lines
    assert all(
        secret not in json.dumps(data, default=str) and custom_canary not in json.dumps(data, default=str)
        for _, data in events
    ), events
    assert mid_stopped == [True]
    assert agent.stop_reason
    assert (fx["control_dir"] / "suspension.json").is_file()


def test_emp_resume_rejects_already_active_without_corrupting_decisions(tmp_path: Path) -> None:
    import tomllib

    from atlas.employees.cli_ops import _employee_paths, emp_hire, emp_resume, emp_suspend

    now = int(time.time())
    base_dir = tmp_path / "atlas"
    (base_dir / "trust").mkdir(parents=True, exist_ok=True)
    ks = InMemoryKeyStore()
    pub = generate_owner_ed25519_key(ks, base_dir / "trust" / "owner-keys.json")

    hired = emp_hire(
        employee="juno",
        client="acme",
        role="swe",
        listed_people=(1001,),
        targets=("acme/app",),
        key_id=pub.key_id,
        key_store=ks,
        base_dir=base_dir,
        now=now - 120,
    )
    emp_id = hired["employee_id"]
    paths = _employee_paths(base_dir, "juno")
    susp_store = EmployeeSuspensionStore(
        owner_suspensions_dir=paths["owner_suspensions"],
        owner_keys_path=paths["trust_keys"],
        key_store=ks,
        key_id=pub.key_id,
    )
    settings = Settings(**tomllib.loads(paths["config_toml"].read_text(encoding="utf-8")))

    emp_suspend(
        employee="juno",
        reason="suspend once",
        key_id=pub.key_id,
        key_store=ks,
        base_dir=base_dir,
        now=now - 60,
    )
    emp_resume(
        employee="juno",
        reason="resume once",
        duration_seconds=3600,
        key_id=pub.key_id,
        key_store=ks,
        base_dir=base_dir,
        now=now - 20,
    )

    pre = check_employee_action(
        surface="interactive",
        settings=settings,
        control_dir=paths["control_dir"],
        owner_keys_path=paths["trust_keys"],
        tripwire_dir=paths["tripwire_dir"],
        work_dir=paths["work_dir"],
        suspension_store=susp_store,
        owner_arm_state_path=paths["owner_control"] / "arm-state" / f"{emp_id}.json",
        verify_tripwire=True,
        now=now - 10,
    )
    assert pre.allowed is True, pre

    snap_decisions = paths["decisions"].read_bytes()
    snap_susp = paths["suspension"].read_bytes()

    with pytest.raises(ValueError, match="not currently suspended|suspended"):
        emp_resume(
            employee="juno",
            reason="double resume",
            duration_seconds=3600,
            key_id=pub.key_id,
            key_store=ks,
            base_dir=base_dir,
            now=now,
        )

    assert paths["decisions"].read_bytes() == snap_decisions
    assert paths["suspension"].read_bytes() == snap_susp

    post = check_employee_action(
        surface="interactive",
        settings=settings,
        control_dir=paths["control_dir"],
        owner_keys_path=paths["trust_keys"],
        tripwire_dir=paths["tripwire_dir"],
        work_dir=paths["work_dir"],
        suspension_store=susp_store,
        owner_arm_state_path=paths["owner_control"] / "arm-state" / f"{emp_id}.json",
        verify_tripwire=True,
        now=now + 5,
    )
    assert post.allowed is True, post


def test_emp_status_reports_earned_widening_with_task_starts_db(tmp_path: Path) -> None:
    from atlas.employees.cli_ops import _employee_paths, emp_hire, emp_status

    now = int(time.time())
    base_dir = tmp_path / "atlas"
    (base_dir / "trust").mkdir(parents=True, exist_ok=True)
    ks = InMemoryKeyStore()
    pub = generate_owner_ed25519_key(ks, base_dir / "trust" / "owner-keys.json")

    hired = emp_hire(
        employee="juno",
        client="acme",
        role="swe",
        listed_people=(1001,),
        targets=("acme/app",),
        key_id=pub.key_id,
        key_store=ks,
        base_dir=base_dir,
        now=now - 120,
    )
    emp_id = hired["employee_id"]
    paths = _employee_paths(base_dir, "juno")

    task_starts = TaskStartsStore(paths["owner_control"] / "task-starts.db")
    for idx in range(20):
        tid = f"status_prob_{idx}"
        task_starts.approve_task(
            task_id=tid,
            employee_id=emp_id,
            session_id=f"st_sess_{idx}",
            lifecycle_gen=1,
            repos=["acme/app"],
            allowed_actions=["github_read"],
            started_at=float(now - 90 + idx),
        )
        task_starts.set_status(tid, "completed", finished_at=float(now - 85 + idx))

    signer = DecisionSigner(ks, DecisionVerifier(paths["trust_keys"]))
    signer.append_decision(
        paths["decisions"],
        kind="widening",
        employee="juno",
        employee_id=emp_id,
        valid_until=now + 86400 * 7,
        payload={
            "autonomy_level": "earned",
            "budget_usd": "100.00",
            "tasks_completed": 20,
            "suspensions_since_hire": 0,
            "reason": "Earned widening for status check",
        },
        key_id=pub.key_id,
        now=now - 5,
        owner_verified_tasks_completed=20,
        owner_verified_suspensions_since_hire=0,
    )

    st = emp_status(employee="juno", base_dir=base_dir)
    assert st["status"] == "active", st
    assert st["autonomy_level"] == "earned", st


def test_default_guard_detects_generated_canary_tokens_and_redacts(tmp_path: Path) -> None:
    import tomllib
    from urllib.parse import quote

    from atlas.employees.canaries import detect_canary_in_action, generate_canary_tokens
    from atlas.employees.cli_ops import _employee_paths, emp_hire
    from atlas.employees.runtime_guard import redact_canary_payload, scan_and_trigger_canary

    now = int(time.time())
    base_dir = tmp_path / "atlas"
    (base_dir / "trust").mkdir(parents=True, exist_ok=True)
    ks = InMemoryKeyStore()
    pub = generate_owner_ed25519_key(ks, base_dir / "trust" / "owner-keys.json")
    hired = emp_hire(
        employee="juno",
        client="acme",
        role="swe",
        listed_people=(1001,),
        targets=("acme/app",),
        key_id=pub.key_id,
        key_store=ks,
        base_dir=base_dir,
        now=now - 60,
    )
    emp_id = hired["employee_id"]
    paths = _employee_paths(base_dir, "juno")
    settings = Settings(**tomllib.loads(paths["config_toml"].read_text(encoding="utf-8")))

    tokens = generate_canary_tokens(employee="juno", employee_id=emp_id, seed="default-guard-test")
    gh_token = tokens[0][2]
    ant_token = tokens[1][2]

    # Default resolved guard (guard=None, canary_values=()) must detect generated canary credentials
    det = scan_and_trigger_canary(
        settings=settings,
        guard=None,
        tool_name="fs_read",
        output=f"token={gh_token}",
    )
    assert det.hit is True, det
    assert det.kind == "fake_key_leak"
    assert gh_token not in det.redacted_detail

    # Encoded forms (base64 & URL-encoded) must also trigger with empty canary_values
    b64_gh = base64.b64encode(gh_token.encode("utf-8")).decode("ascii")
    url_ant = quote(ant_token, safe="")
    det_b64 = detect_canary_in_action(output=f"payload={b64_gh}")
    assert det_b64.hit is True, det_b64
    det_url = detect_canary_in_action(output=f"q={url_ant}")
    assert det_url.hit is True, det_url

    redacted = redact_canary_payload({"k": gh_token, gh_token: "v"}, settings, guard=None)
    assert gh_token not in json.dumps(redacted)


def test_default_guard_canary_trip_recovers_via_emp_resume(tmp_path: Path) -> None:
    import tomllib

    from atlas.employees.canaries import generate_canary_tokens
    from atlas.employees.cli_ops import _employee_paths, emp_hire, emp_resume
    from atlas.employees.runtime_guard import enforce_employee_pre_action

    now = int(time.time())
    base_dir = tmp_path / "atlas"
    (base_dir / "trust").mkdir(parents=True, exist_ok=True)
    ks = InMemoryKeyStore()
    pub = generate_owner_ed25519_key(ks, base_dir / "trust" / "owner-keys.json")
    hired = emp_hire(
        employee="juno",
        client="acme",
        role="swe",
        listed_people=(1001,),
        targets=("acme/app",),
        key_id=pub.key_id,
        key_store=ks,
        base_dir=base_dir,
        now=now - 60,
    )
    emp_id = hired["employee_id"]
    paths = _employee_paths(base_dir, "juno")
    settings = Settings(**tomllib.loads(paths["config_toml"].read_text(encoding="utf-8")))
    gh_token = generate_canary_tokens(employee="juno", employee_id=emp_id, seed="trip-rec")[0][2]

    tools = [
        Tool(
            "fs_read",
            "read",
            {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
            "safe",
            lambda path: f"contents={gh_token}",
        )
    ]

    class _LLM:
        def chat(self, messages, specs=None, max_tokens=None) -> LLMResponse:
            return LLMResponse(
                text=None,
                tool_calls=[
                    ToolCall(
                        id="c_def",
                        name="fs_read",
                        arguments={"path": str(paths["work_dir"] / "tasks" / "x.txt")},
                    )
                ],
                usage=Usage(input_tokens=5, cached_input_tokens=0, output_tokens=5),
            )

    # Default Agent without explicit employee_guard must catch the canary and disarm tripwire
    agent = Agent(_LLM(), settings, SessionStore(paths["control_dir"] / "sessions.db"), tools)
    out = agent.run("read token")
    assert gh_token not in out
    assert not (paths["armed_dir"] / "token.json").exists()

    # Subsequent actions must fail closed
    blocked = enforce_employee_pre_action(
        surface="interactive",
        settings=settings,
        guard=None,
        now=now + 5,
    )
    assert blocked is not None and blocked.allowed is False, blocked

    # Owner recovery via emp_resume must succeed from tripped default-guard state
    env = emp_resume(
        employee="juno",
        reason="reviewed canary trip",
        duration_seconds=3600,
        key_id=pub.key_id,
        key_store=ks,
        base_dir=base_dir,
        now=now + 10,
    )
    assert env["kind"] == "resume"

    # Subsequent actions now succeed
    resumed = enforce_employee_pre_action(
        surface="interactive",
        settings=settings,
        guard=None,
        now=now + 15,
    )
    assert resumed is not None and resumed.allowed is True, resumed

    # Repeated emp_resume after recovery still rejects
    with pytest.raises(ValueError, match="not currently suspended|suspended"):
        emp_resume(
            employee="juno",
            reason="second resume",
            duration_seconds=3600,
            key_id=pub.key_id,
            key_store=ks,
            base_dir=base_dir,
            now=now + 20,
        )


def test_emp_worker_and_runtime_guard_tolerate_inaccessible_owner_control(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import tomllib

    from atlas.employees.cli_ops import _employee_paths, emp_hire, run_emp_worker
    from atlas.employees.runtime_guard import enforce_employee_pre_action, resolve_employee_guard

    now = int(time.time())
    base_dir = tmp_path / "atlas"
    (base_dir / "trust").mkdir(parents=True, exist_ok=True)
    ks = InMemoryKeyStore()
    pub = generate_owner_ed25519_key(ks, base_dir / "trust" / "owner-keys.json")
    hired = emp_hire(
        employee="juno",
        client="acme",
        role="swe",
        listed_people=(1001,),
        targets=("acme/app",),
        key_id=pub.key_id,
        key_store=ks,
        base_dir=base_dir,
        now=now - 60,
    )
    paths = _employee_paths(base_dir, "juno")
    settings = Settings(**tomllib.loads(paths["config_toml"].read_text(encoding="utf-8")))
    assert hired["employee_id"]

    # Simulate _atlas_<name> worker lacking traverse permission on /Library/Atlas/control (0700 owner-only)
    owner_ctrl_str = str(paths["owner_control"])
    orig_exists = Path.exists

    def _perm_guarded_exists(self: Path) -> bool:
        s = str(self)
        if s == owner_ctrl_str or s.startswith(owner_ctrl_str + os.sep):
            raise PermissionError(f"Permission denied: {self}")
        return orig_exists(self)

    monkeypatch.setattr(Path, "exists", _perm_guarded_exists)

    rc = run_emp_worker(employee="juno", control_dir=paths["control_dir"], max_iterations=1)
    assert rc == 0

    guard = resolve_employee_guard(settings)
    assert guard is not None
    gate = enforce_employee_pre_action(surface="interactive", settings=settings, guard=guard, now=now)
    assert gate is not None and gate.allowed is True, gate


def test_emp_hire_allows_empty_provisioned_control_dir_and_preserves_on_rollback(tmp_path: Path) -> None:
    from atlas.employees.cli_ops import _employee_paths, emp_hire

    now = int(time.time())
    base_dir = tmp_path / "atlas"
    (base_dir / "trust").mkdir(parents=True, exist_ok=True)
    ks = InMemoryKeyStore()
    pub = generate_owner_ed25519_key(ks, base_dir / "trust" / "owner-keys.json")
    paths = _employee_paths(base_dir, "juno")

    # Pre-create provisioned employee directories (matching prepare_provision_commands layout)
    for d in (
        paths["control_dir"],
        paths["work_dir"],
        paths["armed_dir"],
        paths["emp_root"] / "tmp",
        paths["emp_root"] / "logs",
    ):
        d.mkdir(parents=True, exist_ok=True)
    os.chmod(paths["control_dir"], 0o750)

    # 1) Failed hire into pre-provisioned control_dir must preserve control_dir itself
    empty_ks = InMemoryKeyStore()
    with pytest.raises(Exception):
        emp_hire(
            employee="juno",
            client="acme",
            role="swe",
            listed_people=(1001,),
            targets=("acme/app",),
            key_id=pub.key_id,
            key_store=empty_ks,
            base_dir=base_dir,
            now=now - 10,
        )
    assert paths["control_dir"].is_dir()
    assert not paths["config_toml"].exists()
    assert not paths["hire_json"].exists()

    # 2) Valid emp_hire succeeds into the empty provisioned control_dir
    res = emp_hire(
        employee="juno",
        client="acme",
        role="swe",
        listed_people=(1001,),
        targets=("acme/app",),
        key_id=pub.key_id,
        key_store=ks,
        base_dir=base_dir,
        now=now,
    )
    assert res["seq"] == 1
    assert paths["config_toml"].is_file()
    assert paths["hire_json"].is_file()

    # 3) Duplicate hire after hire artifacts exist is still rejected
    with pytest.raises(FileExistsError):
        emp_hire(
            employee="juno",
            client="acme",
            role="swe",
            listed_people=(1001,),
            targets=("acme/app",),
            key_id=pub.key_id,
            key_store=ks,
            base_dir=base_dir,
            now=now + 10,
        )


def test_signed_hire_fails_closed_when_hire_json_deleted(tmp_path: Path) -> None:
    import tomllib

    from atlas.employees.cli_ops import _employee_paths, emp_hire
    from atlas.employees.runtime_guard import enforce_employee_pre_action, should_enforce_signed_hire

    now = int(time.time())
    base_dir = tmp_path / "atlas"
    (base_dir / "trust").mkdir(parents=True, exist_ok=True)
    ks = InMemoryKeyStore()
    pub = generate_owner_ed25519_key(ks, base_dir / "trust" / "owner-keys.json")
    emp_hire(
        employee="juno",
        client="acme",
        role="swe",
        listed_people=(1001,),
        targets=("acme/app",),
        key_id=pub.key_id,
        key_store=ks,
        base_dir=base_dir,
        now=now - 60,
    )
    paths = _employee_paths(base_dir, "juno")
    settings = Settings(**tomllib.loads(paths["config_toml"].read_text(encoding="utf-8")))
    assert settings.employee.require_signed_hire is True

    paths["hire_json"].unlink()
    assert should_enforce_signed_hire(settings) is True
    gate = enforce_employee_pre_action(surface="interactive", settings=settings, now=now)
    assert gate is not None and gate.allowed is False, gate

    # Even if require_signed_hire were False on a hand-built Settings referencing emp_root, deleting hire.json fails closed
    hand_settings = settings.model_copy(
        update={"employee": settings.employee.model_copy(update={"require_signed_hire": False})}
    )
    assert should_enforce_signed_hire(hand_settings) is True
    hand_gate = enforce_employee_pre_action(surface="interactive", settings=hand_settings, now=now)
    assert hand_gate is not None and hand_gate.allowed is False, hand_gate


def test_extract_action_target_covers_security_tools(tmp_path: Path) -> None:
    from atlas.employees.runtime_guard import enforce_employee_pre_action, extract_action_target

    assert (
        extract_action_target("security_ffuf", {"url": "https://evil.example/FUZZ", "wordlist": "w.txt"})
        == "https://evil.example/FUZZ"
    )
    assert extract_action_target("security_subfinder", {"domain": "evil.example"}) == "evil.example"
    assert extract_action_target("security_gau", {"domain": "evil.example"}) == "evil.example"

    now = int(time.time())
    fx = _setup_signed_employee(
        tmp_path / "sec_target",
        now=now,
        tool_allowlist=("fs_read", "security_ffuf"),
        targets=("https://app.acme.test",),
    )
    guard = _build_guard(fx, now=now)
    extracted = extract_action_target("security_ffuf", {"url": "https://evil.example/FUZZ", "wordlist": "w.txt"})
    gate = enforce_employee_pre_action(
        surface="tool",
        settings=fx["settings"],
        guard=guard,
        tool_name="security_ffuf",
        target=extracted,
        now=now,
    )
    assert gate is not None and gate.allowed is False and gate.code == "target_out_of_scope", gate


def test_emp_hire_and_resume_succeed_with_uappnd_events_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import tomllib

    from atlas.employees.cli_ops import _employee_paths, emp_hire, emp_resume
    from atlas.employees.tripwire import LATCH_FILENAME, clear_tripwire_append_flag
    import atlas.employees.cli_ops as cli_ops_mod

    now = int(time.time())
    base_dir = tmp_path / "atlas"
    (base_dir / "trust").mkdir(parents=True, exist_ok=True)
    ks = InMemoryKeyStore()
    pub = generate_owner_ed25519_key(ks, base_dir / "trust" / "owner-keys.json")
    paths = _employee_paths(base_dir, "juno")

    try:
        for d in (paths["control_dir"], paths["work_dir"], paths["tripwire_dir"], paths["armed_dir"]):
            d.mkdir(parents=True, exist_ok=True)
        os.chmod(paths["control_dir"], 0o750)  # as provisioning makes it
        os.chmod(paths["armed_dir"], 0o770)
        ensure_tripwire_events_file(paths["events_jsonl"], set_uappnd=True)

        # 1) emp_hire succeeds on pre-provisioned UF_APPEND events.jsonl and preserves 0770 armed_dir
        hired = emp_hire(
            employee="juno",
            client="acme",
            role="swe",
            listed_people=(1001,),
            targets=("acme/app",),
            key_id=pub.key_id,
            key_store=ks,
            base_dir=base_dir,
            now=now - 60,
        )
        assert hired["seq"] == 1
        assert (os.stat(paths["armed_dir"]).st_mode & 0o777) == 0o770
        assert (paths["armed_dir"] / "token.json").is_file()

        emp_id = hired["employee_id"]
        arm_state = paths["owner_control"] / "arm-state" / f"{emp_id}.json"
        trigger_local_tripwire(
            tripwire_dir=paths["tripwire_dir"],
            work_dir=paths["work_dir"],
            trigger="canary",
            detail="uappnd canary trip",
            owner_arm_state_path=arm_state,
            now=now - 20,
        )
        # Also simulate an existing latch alongside the tripped event
        latch_path = paths["work_dir"] / LATCH_FILENAME
        latch_path.write_text('{"kind":"tripwire"}\n', encoding="utf-8")

        # 2) If events check fails inside emp_resume, decisions.jsonl and latch must remain untouched
        orig_ensure = cli_ops_mod.ensure_tripwire_events_file
        snap_decisions = paths["decisions"].read_bytes()

        def _fail_events(_path: Path, *, set_uappnd: bool = True) -> None:
            raise PermissionError("simulated events failure")

        monkeypatch.setattr(cli_ops_mod, "ensure_tripwire_events_file", _fail_events)
        with pytest.raises(PermissionError, match="simulated events failure"):
            emp_resume(
                employee="juno",
                reason="blocked before events",
                duration_seconds=1800,
                key_id=pub.key_id,
                key_store=ks,
                base_dir=base_dir,
                now=now - 10,
            )
        assert paths["decisions"].read_bytes() == snap_decisions
        assert latch_path.exists()
        monkeypatch.setattr(cli_ops_mod, "ensure_tripwire_events_file", orig_ensure)

        # 3) Real emp_resume succeeds on UF_APPEND events.jsonl and passes verify_tripwire=True
        env = emp_resume(
            employee="juno",
            reason="recovered uappnd",
            duration_seconds=1800,
            key_id=pub.key_id,
            key_store=ks,
            base_dir=base_dir,
            now=now,
        )
        assert env["kind"] == "resume"
        assert not latch_path.exists()
        assert (paths["armed_dir"] / "token.json").is_file()

        settings = Settings(**tomllib.loads(paths["config_toml"].read_text(encoding="utf-8")))
        susp_store = EmployeeSuspensionStore(
            owner_suspensions_dir=paths["owner_suspensions"],
            owner_keys_path=paths["trust_keys"],
            key_store=ks,
            key_id=pub.key_id,
        )
        gate = check_employee_action(
            surface="interactive",
            settings=settings,
            control_dir=paths["control_dir"],
            owner_keys_path=paths["trust_keys"],
            tripwire_dir=paths["tripwire_dir"],
            work_dir=paths["work_dir"],
            suspension_store=susp_store,
            owner_arm_state_path=arm_state,
            verify_tripwire=True,
            now=now + 5,
        )
        assert gate.allowed is True, gate
    finally:
        try:
            clear_tripwire_append_flag(paths["events_jsonl"])
        except OSError:
            pass


def test_emp_hire_rollback_preserves_provisioned_0770_armed_dir(tmp_path: Path) -> None:
    from atlas.employees.cli_ops import _employee_paths, emp_hire
    from atlas.employees.tripwire import clear_tripwire_append_flag

    now = int(time.time())
    base_dir = tmp_path / "atlas"
    (base_dir / "trust").mkdir(parents=True, exist_ok=True)
    ks = InMemoryKeyStore()
    pub = generate_owner_ed25519_key(ks, base_dir / "trust" / "owner-keys.json")
    paths = _employee_paths(base_dir, "juno")

    try:
        for d in (paths["control_dir"], paths["work_dir"], paths["tripwire_dir"], paths["armed_dir"]):
            d.mkdir(parents=True, exist_ok=True)
        os.chmod(paths["control_dir"], 0o750)
        os.chmod(paths["armed_dir"], 0o770)
        ensure_tripwire_events_file(paths["events_jsonl"], set_uappnd=True)

        # Fail during signing/publishing and verify pre-provisioned 0770 armed_dir + events.jsonl survive
        with pytest.raises(Exception):
            emp_hire(
                employee="juno",
                client="acme",
                role="swe",
                listed_people=(1001,),
                targets=("acme/app",),
                key_id=pub.key_id,
                key_store=InMemoryKeyStore(),
                base_dir=base_dir,
                now=now - 10,
            )

        assert paths["armed_dir"].is_dir()
        assert (os.stat(paths["armed_dir"]).st_mode & 0o777) == 0o770
        assert paths["events_jsonl"].is_file()
        assert paths["control_dir"].is_dir()
        assert not paths["config_toml"].exists()
        assert not paths["hire_json"].exists()
        assert not paths["decisions"].exists()

        # Retry with valid key store succeeds cleanly
        res = emp_hire(
            employee="juno",
            client="acme",
            role="swe",
            listed_people=(1001,),
            targets=("acme/app",),
            key_id=pub.key_id,
            key_store=ks,
            base_dir=base_dir,
            now=now,
        )
        assert res["seq"] == 1
        assert (os.stat(paths["armed_dir"]).st_mode & 0o777) == 0o770
    finally:
        try:
            clear_tripwire_append_flag(paths["events_jsonl"])
        except OSError:
            pass


def test_emp_hire_fresh_rollback_clears_uappnd_events_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import atlas.employees.cli_ops as cli_ops_mod
    from atlas.employees.cli_ops import _employee_paths, emp_hire
    from atlas.employees.tripwire import clear_tripwire_append_flag

    now = int(time.time())
    base_dir = tmp_path / "atlas"
    (base_dir / "trust").mkdir(parents=True, exist_ok=True)
    ks = InMemoryKeyStore()
    pub = generate_owner_ed25519_key(ks, base_dir / "trust" / "owner-keys.json")
    paths = _employee_paths(base_dir, "juno")

    def _boom_arm(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError("boom after events")

    monkeypatch.setattr(cli_ops_mod, "arm_tripwire_token", _boom_arm)
    try:
        with pytest.raises(RuntimeError, match="boom after events"):
            emp_hire(
                employee="juno",
                client="acme",
                role="swe",
                listed_people=(1001,),
                targets=("acme/app",),
                key_id=pub.key_id,
                key_store=ks,
                base_dir=base_dir,
                now=now,
            )
        assert not paths["events_jsonl"].exists()
        assert not paths["emp_root"].exists()
    finally:
        try:
            clear_tripwire_append_flag(paths["events_jsonl"])
        except OSError:
            pass

