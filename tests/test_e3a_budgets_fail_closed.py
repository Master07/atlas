from __future__ import annotations

import json
import threading
import time
from decimal import Decimal
from pathlib import Path

import pytest

from atlas.agent.loop import Agent
from atlas.agent.session import SessionStore
from atlas.config import EmployeeRuntimeConfig, LifecycleConfig, ModelPrice, PolicyConfig, Settings, UsageConfig
from atlas.lifecycle import suspension, triggers
from atlas.providers.base import LLMClient, LLMResponse, ToolCall, Usage
from atlas.tools import all_tools


def _emp_settings(
    tmp_path: Path,
    *,
    budget: float = 0.05,
    price: ModelPrice | None = None,
    usage_enabled: bool = True,
    sealed: bool = False,
) -> Settings:
    ws = tmp_path / "ws"
    st = tmp_path / "state"
    ws.mkdir(parents=True, exist_ok=True)
    st.mkdir(parents=True, exist_ok=True)
    return Settings(
        workspace=ws,
        state_dir=st,
        usage=UsageConfig(enabled=usage_enabled),
        lifecycle=LifecycleConfig(monthly_budget_usd=budget),
        policy=PolicyConfig(shell_sandbox="employee", tool_allowlist=["fs_read", "fs_write"]),
        employee=EmployeeRuntimeConfig(
            enabled=True,
            employee_id="emp_1",
            name="juno",
            model_price_usd=price or ModelPrice(input=1000.0, cached_input=100.0, output=2000.0),
            offboarding_sealed=sealed,
        ),
    )


class _DummyClient(LLMClient):
    model = "custom-local-model"
    base_url = "http://127.0.0.1:11434/v1"

    def __init__(self, responses: list[LLMResponse] | None = None) -> None:
        self._responses = list(responses or [])

    def chat(self, messages: list[dict], tools: list[dict] | None = None, *, max_tokens: int | None = None) -> LLMResponse:
        return self._responses.pop(0) if self._responses else LLMResponse(text="done")


def test_loopback_base_url_bills_decimal_price_and_ignores_usage_disabled(tmp_path: Path) -> None:
    from atlas import usage

    settings = _emp_settings(tmp_path, budget=0.05, usage_enabled=False)
    assert settings.usage.enabled is True  # forced on for employees
    client = _DummyClient()
    resp = LLMResponse(text="ok", usage=Usage(input_tokens=30, cached_input_tokens=0, output_tokens=20))
    # 30 * 1000 / 1e6 + 20 * 2000 / 1e6 = 0.03 + 0.04 = 0.07 >= 0.05
    usage.record(settings, client, resp, source="chat", session_id="s1", call_id="c-loopback-1")
    spend = usage.employee_month_spend(settings)
    assert spend == Decimal("0.07")
    assert triggers.check_budget(settings, client, resp) is True
    assert suspension.is_suspended(settings) is True


def test_response_usage_none_suspends_immediately_and_blocks_tool_calls(tmp_path: Path) -> None:
    settings = _emp_settings(tmp_path, budget=10.0)
    target = settings.workspace / "should_not_exist.txt"
    client = _DummyClient([
        LLMResponse(
            text="creating file",
            tool_calls=[ToolCall(id="tc1", name="fs_write", arguments={"path": str(target), "content": "hi"})],
            usage=None,
        )
    ])
    agent = Agent(client, settings, SessionStore(settings.db_path), all_tools(), confirm_fn=lambda _: True)
    reply = agent.run("write file")
    assert "stopped" in reply.lower() or "suspended" in reply.lower()
    assert suspension.is_suspended(settings) is True
    assert not target.exists()


@pytest.mark.parametrize(
    "bad_bytes",
    [
        b"\xff\xfe\xfd\n",
        b"{not json\n",
        b'{"ts": 1765000000.0, "model": "x", "input": -1, "cached": 0, "output": 0}\n',
        b'{"ts": 1765000000.0, "model": "x", "input": 10}\n',
    ],
)
def test_corrupt_usage_history_fails_closed_instead_of_returning_partial(
    tmp_path: Path, bad_bytes: bytes
) -> None:
    from atlas import usage

    settings = _emp_settings(tmp_path, budget=100.0)
    folder = settings.state_dir / "usage"
    folder.mkdir(parents=True, exist_ok=True)
    month_file = folder / (time.strftime("%Y-%m") + ".jsonl")
    month_file.write_bytes(bad_bytes)

    with pytest.raises(usage.UsageIntegrityError) as exc:
        usage.employee_month_spend(settings)
    assert exc.value.code == "usage_corrupt"
    assert triggers.check_budget_before_action(settings) is not None
    assert suspension.is_suspended(settings) is True


def test_truncated_committed_usage_prefix_detected_by_hash_chain(tmp_path: Path) -> None:
    from atlas import usage

    settings = _emp_settings(tmp_path, budget=100.0)
    client = _DummyClient()
    resp = LLMResponse(text="ok", usage=Usage(input_tokens=10, cached_input_tokens=0, output_tokens=10))
    usage.record(settings, client, resp, source="chat", session_id="s1", call_id="c-trunc-1")
    usage.record(settings, client, resp, source="chat", session_id="s1", call_id="c-trunc-2")

    month_file = next((settings.state_dir / "usage").glob("*.jsonl"))
    # Truncate one previously committed line -> state hash/line count mismatch must fail closed.
    lines = month_file.read_text(encoding="utf-8").splitlines()
    month_file.write_text(lines[0] + "\n", encoding="utf-8")

    with pytest.raises(usage.UsageIntegrityError) as exc:
        usage.employee_month_spend(settings)
    assert exc.value.code == "usage_corrupt"


def test_direct_usage_append_stops_next_mutating_tool_immediately_bypassing_cache(tmp_path: Path) -> None:
    from atlas import usage

    settings = _emp_settings(tmp_path, budget=0.05)
    # Prime stale-cache check while spend is $0
    assert triggers.month_spend(settings)[0] == 0.0
    assert triggers.check_budget_before_action(settings) is None

    # Append a costly row directly on disk -> very next check/action must see it immediately (no 30s TTL wait)
    client = _DummyClient()
    resp = LLMResponse(text="ok", usage=Usage(input_tokens=100, cached_input_tokens=0, output_tokens=0))
    usage.record(settings, client, resp, source="chat", session_id="s1", call_id="c-direct-1")
    reason = triggers.check_budget_before_action(settings)
    assert reason is not None
    assert suspension.is_suspended(settings) is True


def test_concurrent_employee_calls_near_cap_are_serialized(tmp_path: Path) -> None:
    settings = _emp_settings(tmp_path, budget=0.05)
    # Two calls each worth $0.03: first succeeds, second must be refused by serialized admission!
    barrier = threading.Barrier(2)
    outcomes: list[str] = []
    lock = threading.Lock()

    def worker(idx: int) -> None:
        barrier.wait(timeout=5)
        try:
            res = triggers.serialized_employee_model_call(
                settings,
                call_id=f"call-{idx}",
                model="gpt-5-mini",
                estimated_max_cost_usd=Decimal("0.04"),
                session_id="s1",
                fn=lambda: LLMResponse(
                    text="ok", usage=Usage(input_tokens=30, cached_input_tokens=0, output_tokens=0)
                ),
            )
            tag = "ok" if res is not None else "none"
        except triggers.usage.UsageIntegrityError as exc:
            tag = exc.code
        except triggers.BudgetExceededError:
            tag = "budget_exceeded"
        with lock:
            outcomes.append(tag)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)

    assert sorted(outcomes) == ["budget_exceeded", "ok"]


def test_crash_recovery_pending_call_and_offboarding_seal(tmp_path: Path) -> None:
    from atlas import usage

    settings = _emp_settings(tmp_path, budget=10.0)
    # Case A: crash after pending_call commit before provider response -> blocks until reconciled
    usage.begin_pending_call(
        settings, call_id="c-crash-1", estimated_max_cost_usd=Decimal("0.25"), session_id="s1"
    )
    with pytest.raises(usage.UsageIntegrityError) as exc:
        usage.employee_month_spend(settings)
    assert exc.value.code == "unreconciled_call"

    usage.reconcile_pending_call(settings, call_id="c-crash-1", book_conservative=True)
    assert usage.employee_month_spend(settings) == Decimal("0.25")

    # Case B: crash after jsonl append (with matching call_id) before usage-state clear -> spend still counted
    usage.begin_pending_call(
        settings, call_id="c-crash-2", estimated_max_cost_usd=Decimal("0.50"), session_id="s1"
    )
    month_file = settings.state_dir / "usage" / (time.strftime("%Y-%m") + ".jsonl")
    row = {
        "ts": time.time(),
        "source": "chat",
        "session_id": "s1",
        "call_id": "c-crash-2",
        "model": "gpt-5-mini",
        "local": False,
        "input": 100,
        "cached": 0,
        "output": 0,
        "reasoning": 0,
        "cache_write": 0,
    }
    with open(month_file, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(row, separators=(",", ":")) + "\n")
    # 0.25 (reconciled) + 0.10 (100 * 1000 / 1e6) = 0.35
    assert usage.employee_month_spend(settings) == Decimal("0.35")

    # Case C: offboarding seal refuses new writes and never recreates usage dir after deletion
    usage.seal_usage(settings)
    sealed = _emp_settings(tmp_path / "sealed", budget=10.0, sealed=True)
    assert not (sealed.state_dir / "usage").exists()
    with pytest.raises(usage.UsageIntegrityError) as exc2:
        usage.record(
            sealed,
            _DummyClient(),
            LLMResponse(text="x", usage=Usage(input_tokens=1, cached_input_tokens=0, output_tokens=1)),
            source="chat",
            call_id="c-sealed-1",
        )
    assert exc2.value.code == "offboarding_sealed"
    assert not (sealed.state_dir / "usage").exists()


def test_employee_resume_after_budget_suspend_does_not_auto_rearm(tmp_path: Path) -> None:
    from atlas import usage

    settings = _emp_settings(tmp_path, budget=0.05)
    assert settings.lifecycle.budget_auto_rearm is False
    client = _DummyClient()
    resp = LLMResponse(text="ok", usage=Usage(input_tokens=60, cached_input_tokens=0, output_tokens=0))
    usage.record(settings, client, resp, source="chat", session_id="s1", call_id="c-rearm-1")
    assert triggers.check_budget(settings, client, resp) is True
    suspension.resume(settings, "owner resumed without widening budget", by="cockpit")
    # Must NOT get +budget/4 headroom! Still over $0.05 budget -> blocks immediately.
    assert triggers._threshold(settings) == 0.05
    assert triggers.check_budget_before_action(settings) is not None
    assert suspension.is_suspended(settings) is True


def test_agent_run_serializes_concurrent_calls_and_omitted_usage_keeps_pending_call(tmp_path: Path) -> None:
    from atlas import usage

    settings = _emp_settings(
        tmp_path,
        budget=0.04,
        price=ModelPrice(input=5.0, cached_input=0.5, output=20.0),
    )
    entered = 0
    enter_lock = threading.Lock()
    hold = threading.Event()
    in_flight_started = threading.Event()

    class _SlowCountingClient(LLMClient):
        model = "gpt-5-mini"
        base_url = None

        def chat(self, messages: list[dict], tools: list[dict] | None = None, *, max_tokens: int | None = None) -> LLMResponse:
            nonlocal entered
            with enter_lock:
                entered += 1
                in_flight_started.set()
            hold.wait(timeout=2.0)
            # 3000 * 5 / 1e6 + 1000 * 20 / 1e6 = 0.015 + 0.020 = 0.035 USD
            return LLMResponse(text="done", usage=Usage(input_tokens=3000, cached_input_tokens=0, output_tokens=1000))

    client = _SlowCountingClient()
    a1 = Agent(client, settings, SessionStore(settings.db_path), all_tools(), confirm_fn=lambda _: True)
    a2 = Agent(client, settings, SessionStore(settings.db_path), all_tools(), confirm_fn=lambda _: True)

    replies: list[str] = []
    t1 = threading.Thread(target=lambda: replies.append(a1.run("first")))
    t1.start()
    assert in_flight_started.wait(timeout=2.0)
    # Second agent starts while first is inside client.chat -> must wait on lock and see $0.035 + est > $0.04
    t2 = threading.Thread(target=lambda: replies.append(a2.run("second")))
    t2.start()
    time.sleep(0.1)
    hold.set()
    t1.join(timeout=5.0)
    t2.join(timeout=5.0)

    assert entered == 1
    assert len(replies) == 2
    assert any(("exceed" in r.lower() or "budget" in r.lower()) and "unreconciled" not in r.lower() for r in replies)

    # Ample budget: two concurrent Agent runs serialize without false unreconciled_call suspension
    s_ample = _emp_settings(
        tmp_path / "ample",
        budget=1.00,
        price=ModelPrice(input=5.0, cached_input=0.5, output=20.0),
    )
    entered_ample = 0
    ample_lock = threading.Lock()
    hold_ample = threading.Event()
    started_ample = threading.Event()

    class _AmpleClient(LLMClient):
        model = "gpt-5-mini"
        base_url = None

        def chat(self, messages: list[dict], tools: list[dict] | None = None, *, max_tokens: int | None = None) -> LLMResponse:
            nonlocal entered_ample
            with ample_lock:
                entered_ample += 1
                if entered_ample == 1:
                    started_ample.set()
            if entered_ample == 1:
                hold_ample.wait(timeout=2.0)
            return LLMResponse(text="done", usage=Usage(input_tokens=3000, cached_input_tokens=0, output_tokens=1000))

    c_ample = _AmpleClient()
    b1 = Agent(c_ample, s_ample, SessionStore(s_ample.db_path), all_tools(), confirm_fn=lambda _: True)
    b2 = Agent(c_ample, s_ample, SessionStore(s_ample.db_path), all_tools(), confirm_fn=lambda _: True)
    ample_replies: list[str] = []
    tb1 = threading.Thread(target=lambda: ample_replies.append(b1.run("first")))
    tb1.start()
    assert started_ample.wait(timeout=2.0)
    tb2 = threading.Thread(target=lambda: ample_replies.append(b2.run("second")))
    tb2.start()
    time.sleep(0.1)
    hold_ample.set()
    tb1.join(timeout=5.0)
    tb2.join(timeout=5.0)
    assert entered_ample == 2
    assert ample_replies == ["done", "done"]
    assert suspension.is_suspended(s_ample) is False

    # Omitted usage leaves pending_call armed even if someone calls suspension.resume directly
    s2 = _emp_settings(tmp_path / "omit", budget=10.0)
    c2 = _DummyClient([LLMResponse(text="no usage", usage=None)])
    a3 = Agent(c2, s2, SessionStore(s2.db_path), all_tools(), confirm_fn=lambda _: True)
    reply3 = a3.run("hello")
    assert "stopped" in reply3.lower() or "suspended" in reply3.lower()
    assert suspension.is_suspended(s2) is True
    with pytest.raises(usage.UsageIntegrityError) as exc:
        suspension.resume(s2, "manual resume without usage reconciliation", by="cockpit")
    assert exc.value.code == "unreconciled_call"
    assert suspension.is_suspended(s2) is True
    reason = triggers.check_budget_before_action(s2)
    assert reason is not None and "suspended" in reason.lower()
    with pytest.raises(usage.UsageIntegrityError) as exc2:
        usage.employee_month_spend(s2)
    assert exc2.value.code == "unreconciled_call"


def test_employee_budget_threshold_always_ignores_auto_rearm(tmp_path: Path) -> None:
    from atlas import usage

    settings = _emp_settings(tmp_path, budget=0.05)
    forced_rearm = settings.model_copy(
        update={"lifecycle": settings.lifecycle.model_copy(update={"budget_auto_rearm": True})}
    )
    client = _DummyClient()
    resp = LLMResponse(text="ok", usage=Usage(input_tokens=60, cached_input_tokens=0, output_tokens=0))
    usage.record(forced_rearm, client, resp, source="chat", session_id="s1", call_id="c-rearm-2")
    triggers.check_budget(forced_rearm, client, resp)
    suspension.resume(forced_rearm, "owner resumed", by="cockpit")
    assert triggers._threshold(forced_rearm) == 0.05


def test_inflight_call_unbilled_refusal_and_task_runner_final_employee_cost(tmp_path: Path) -> None:
    from atlas import usage
    from atlas.agent.runner import AgentRunner
    from atlas.tasks.runner import TaskRunner
    from atlas.tasks.store import TaskStore

    class _LocalBroker:
        def __init__(self) -> None:
            self.confirmations: list = []

        def decide(self, surface, conf, *, stop=None, timeout=None, on_wait=None) -> bool:
            self.confirmations.append(conf)
            return False

        def withdraw_session(self, session_id: str) -> None:
            pass

    settings = _emp_settings(tmp_path / "inflight", budget=1.00, price=ModelPrice(input=10.0, cached_input=1.0, output=20.0))
    entered = threading.Event()
    release = threading.Event()
    observed: dict[str, object] = {}

    class _BlockedClient(LLMClient):
        model = "custom-local-model"
        base_url = "http://127.0.0.1:11434/v1"

        def chat(self, messages: list[dict], tools: list[dict] | None = None, *, max_tokens: int | None = None) -> LLMResponse:
            entered.set()
            release.wait(timeout=3.0)
            return LLMResponse(text="ok", usage=Usage(input_tokens=1000, cached_input_tokens=0, output_tokens=500))

    agent = Agent(_BlockedClient(), settings, SessionStore(settings.db_path), all_tools(), confirm_fn=lambda _: True)
    t = threading.Thread(target=lambda: observed.setdefault("reply", agent.run("hi")))
    t.start()
    assert entered.wait(timeout=2.0)

    # While call is in flight, cockpit status/spend and pre-tool budget check succeed without blocking or crashing
    observed["pre"] = triggers.check_budget_before_action(settings)
    observed["status"] = triggers.budget_status(settings)
    observed["spend"] = usage.employee_month_spend(settings)
    release.set()
    t.join(timeout=5.0)

    assert observed["pre"] is None
    assert observed["status"]["spend_usd"] > 0
    assert observed["spend"] > Decimal("0")
    assert observed["reply"] == "ok"

    # serialized_employee_model_call must raise BudgetExceededError (never return reply) when usage is None
    s_omit = _emp_settings(tmp_path / "ser_omit", budget=10.0)
    with pytest.raises(triggers.BudgetExceededError):
        triggers.serialized_employee_model_call(
            s_omit,
            call_id="c-omit-1",
            model="gpt-5-mini",
            estimated_max_cost_usd=Decimal("0.01"),
            fn=lambda: LLMResponse(text="unbilled", usage=None),
        )
    assert suspension.is_suspended(s_omit) is True

    # TaskRunner preserves employee_task_spend (even on loopback base_url) on completion instead of session_cost $0
    emp_root = tmp_path / "tr_cost"
    ws, st = emp_root / "work", emp_root / "state"
    ws.mkdir(parents=True)
    st.mkdir(parents=True)
    tr_settings = Settings(
        workspace=ws,
        state_dir=st,
        lifecycle=LifecycleConfig(monthly_budget_usd=5.0),
        policy=PolicyConfig(shell_sandbox="employee", tool_allowlist=["fs_read"]),
        employee=EmployeeRuntimeConfig(
            enabled=True,
            employee_id="emp_1",
            name="juno",
            model_price_usd=ModelPrice(input=1000.0, cached_input=100.0, output=2000.0),
        ),
    )
    sessions = SessionStore(tr_settings.db_path)
    store = TaskStore(tr_settings)
    task = store.propose("Cost check", "Check final employee cost")
    store.start(task.id)

    def make_agent(scoped: Settings, sid: str) -> AgentRunner:
        c = _DummyClient([LLMResponse(text="done", usage=Usage(input_tokens=10, cached_input_tokens=0, output_tokens=5))])
        ag = Agent(c, scoped, sessions, all_tools(), interactive=True)
        ag.session_id = sid
        ag.messages = [{"role": "system", "content": "sys"}]
        return AgentRunner(ag)

    tr = TaskRunner(tr_settings, store, broker=_LocalBroker(), make_agent=make_agent, new_session=sessions.new)
    ev = threading.Event()
    tr._stops[task.id] = ev
    tr._run_task(task.id, ev)
    done_task = store.get(task.id)
    assert done_task.cost_complete is True
    # 10 * 1000 / 1e6 + 5 * 2000 / 1e6 = 0.01 + 0.01 = 0.02 USD (not $0 from loopback session_cost)
    assert done_task.cost_usd == pytest.approx(0.02)


def test_concurrent_calls_run_without_holding_lock_across_io_and_prior_month_delete_fails_closed(tmp_path: Path) -> None:
    from atlas import usage

    # 1. With ample budget, two concurrent calls execute provider I/O simultaneously (Barrier proves lock isn't held!)
    settings = _emp_settings(
        tmp_path / "conc_io",
        budget=1.00,
        price=ModelPrice(input=5.0, cached_input=0.5, output=20.0),
    )
    barrier = threading.Barrier(2, timeout=2.0)

    class _ConcurrentClient(LLMClient):
        model = "gpt-5-mini"
        base_url = None

        def chat(self, messages: list[dict], tools: list[dict] | None = None, *, max_tokens: int | None = None) -> LLMResponse:
            barrier.wait()
            return LLMResponse(text="ok", usage=Usage(input_tokens=100, cached_input_tokens=0, output_tokens=50))

    c = _ConcurrentClient()
    a1 = Agent(c, settings, SessionStore(settings.db_path), all_tools(), confirm_fn=lambda _: True)
    a2 = Agent(c, settings, SessionStore(settings.db_path), all_tools(), confirm_fn=lambda _: True)
    out: list[str] = []
    t1 = threading.Thread(target=lambda: out.append(a1.run("one")))
    t2 = threading.Thread(target=lambda: out.append(a2.run("two")))
    t1.start()
    t2.start()
    t1.join(timeout=5.0)
    t2.join(timeout=5.0)
    assert out == ["ok", "ok"]
    assert suspension.is_suspended(settings) is False

    # 2. estimate_employee_call_cost_usd honors max_output_tokens & max_call_cost_usd
    s_ceil = settings.model_copy(
        update={"employee": settings.employee.model_copy(update={"max_output_tokens": 4096})}
    )
    est_4k = triggers.estimate_employee_call_cost_usd(s_ceil, [{"role": "user", "content": "hi"}])
    est_1k = triggers.estimate_employee_call_cost_usd(settings, [{"role": "user", "content": "hi"}])
    assert est_4k > est_1k
    s_fixed = settings.model_copy(
        update={"employee": settings.employee.model_copy(update={"max_call_cost_usd": 0.42})}
    )
    assert triggers.estimate_employee_call_cost_usd(s_fixed, [{"role": "user", "content": "hi"}]) == Decimal("0.42")

    # 3. employee_task_spend fails closed if a previously recorded month file in state['months'] is missing on disk
    s_hist = _emp_settings(tmp_path / "hist_del", budget=10.0)
    folder = s_hist.state_dir / "usage"
    folder.mkdir(parents=True, exist_ok=True)
    prior_ym = "2025-11"
    (folder / f"{prior_ym}.jsonl").write_text("", encoding="utf-8")
    state = usage._empty_state()
    state["months"][prior_ym] = {"lines": 1, "chain_sha256": "abc"}
    usage._atomic_write_json(usage.usage_state_path(s_hist), state)
    (folder / f"{prior_ym}.jsonl").unlink()
    with pytest.raises(usage.UsageIntegrityError) as exc_m:
        usage.employee_task_spend(s_hist, "s1", since=1730419200.0)
    assert exc_m.value.code == "usage_corrupt"


def test_provider_payload_caps_employee_max_output_tokens_and_validates_schema(tmp_path: Path) -> None:
    import json
    import httpx
    from atlas import usage
    from atlas.providers.anthropic import AnthropicClient
    from atlas.providers.openai_compat import OpenAICompatClient

    seen_payloads: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        seen_payloads.append(body)
        if request.url.path.endswith("/messages"):
            return httpx.Response(
                200,
                json={"content": [{"type": "text", "text": "ok"}], "usage": {"input_tokens": 5, "output_tokens": 2}},
            )
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"role": "assistant", "content": "ok"}}],
                "usage": {"prompt_tokens": 5, "completion_tokens": 2},
            },
        )

    transport = httpx.MockTransport(handler)
    hx = httpx.Client(transport=transport)

    emp = _emp_settings(tmp_path / "cap_wire", budget=5.0)
    emp = emp.model_copy(update={"employee": emp.employee.model_copy(update={"max_output_tokens": 777})})

    # OpenAI endpoint sends max_completion_tokens; Ollama endpoint sends max_tokens; Anthropic overrides max_tokens
    oa_client = OpenAICompatClient(
        model="gpt-5-mini", base_url="https://api.openai.com/v1", client=hx, provider_name="openai"
    )
    ol_client = OpenAICompatClient(
        model="llama3.1", base_url="http://127.0.0.1:11434/v1", client=hx, provider_name="ollama"
    )
    an_client = AnthropicClient(model="claude-sonnet-4-6", api_key="k", client=hx)

    for cl in (oa_client, ol_client, an_client):
        Agent(cl, emp, SessionStore(emp.db_path), all_tools(), confirm_fn=lambda _: True).run("hi")

    assert seen_payloads[0]["max_completion_tokens"] == 777
    assert seen_payloads[1]["max_tokens"] == 777
    assert seen_payloads[2]["max_tokens"] == 777

    # Personal mode OpenAICompatClient omits max_tokens / max_completion_tokens by default
    pers = Settings(workspace=tmp_path / "p_ws", state_dir=tmp_path / "p_st")
    pers.workspace.mkdir()
    pers.state_dir.mkdir()
    seen_payloads.clear()
    Agent(oa_client, pers, SessionStore(pers.db_path), all_tools(), confirm_fn=lambda _: True).run("hi")
    assert "max_tokens" not in seen_payloads[0]
    assert "max_completion_tokens" not in seen_payloads[0]

    # Estimator counts specs and floors at max(est, max_call_cost_usd)
    from atlas.providers.base import ToolSpec

    small_est = triggers.estimate_employee_call_cost_usd(emp, [{"role": "user", "content": "hi"}], specs=[])
    big_spec = ToolSpec(name="big", description="x" * 6000, parameters={"type": "object", "properties": {}})
    big_est = triggers.estimate_employee_call_cost_usd(emp, [{"role": "user", "content": "hi"}], specs=[big_spec])
    assert big_est > small_est

    capped = emp.model_copy(
        update={
            "employee": emp.employee.model_copy(
                update={"max_call_cost_usd": 0.01, "model_price_usd": ModelPrice(input=1000.0, cached_input=0.0, output=1000.0)}
            )
        }
    )
    assert triggers.estimate_employee_call_cost_usd(capped, [{"role": "user", "content": "hi"}], specs=[big_spec]) > Decimal("0.01")

    # Symlinked usage dir and malformed usage-state.json fields rejected; float('inf') config rejected
    s_sym = _emp_settings(tmp_path / "sym_usage", budget=5.0)
    real_u = tmp_path / "real_usage_target"
    real_u.mkdir()
    (s_sym.state_dir / "usage").symlink_to(real_u)
    with pytest.raises(usage.UsageIntegrityError):
        usage.employee_month_spend(s_sym)

    s_bad = _emp_settings(tmp_path / "bad_state", budget=5.0)
    (s_bad.state_dir / "usage").mkdir(parents=True)
    usage.usage_state_path(s_bad).write_text('{"version":1,"pending_calls":[],"months":{}}', encoding="utf-8")
    with pytest.raises(usage.UsageIntegrityError):
        usage.employee_month_spend(s_bad)

    with pytest.raises(Exception):
        EmployeeRuntimeConfig(
            enabled=True,
            employee_id="e1",
            name="juno",
            model_price_usd=ModelPrice(input=1.0, cached_input=0.0, output=1.0),
            max_call_cost_usd=float("inf"),
        )


def test_e3a_second_pass_budget_and_usage_regressions(tmp_path: Path) -> None:
    from atlas import memory_maintenance, triage, usage

    price = ModelPrice(input=1000.0, cached_input=100.0, output=2000.0)

    # 1. Missing usage-state.json while month *.jsonl exists fails closed in both month & task readers
    s_miss = _emp_settings(tmp_path / "miss_state", budget=10.0, price=price)
    usage.begin_pending_call(s_miss, call_id="c-miss-1", estimated_max_cost_usd=Decimal("0.50"), session_id="s1")
    usage.reconcile_pending_call(s_miss, call_id="c-miss-1", book_conservative=True)
    mf = s_miss.state_dir / "usage" / (time.strftime("%Y-%m") + ".jsonl")
    mf.write_text('{"ts":1765000000.0,"source":"chat","session_id":"s1","call_id":"c-x","model":"gpt-5-mini","local":false,"input":1,"cached":0,"output":0}\n', encoding="utf-8")
    usage.usage_state_path(s_miss).unlink()
    with pytest.raises(usage.UsageIntegrityError, match="usage-state.json missing"):
        usage.employee_month_spend(s_miss)
    with pytest.raises(usage.UsageIntegrityError, match="usage-state.json missing"):
        usage.employee_task_spend(s_miss, "s1", since=0.0)

    # 2. commit_employee_usage(call_id=None) fails closed and never wipes an in-flight pending_call
    s_cid = _emp_settings(tmp_path / "cid_req", budget=10.0, price=price)
    usage.register_active_call(s_cid, "live-1", Decimal("0.10"))
    try:
        usage.begin_pending_call(s_cid, call_id="live-1", estimated_max_cost_usd=Decimal("0.10"), session_id="s1")
        with pytest.raises(usage.UsageIntegrityError):
            usage.record(
                s_cid,
                _DummyClient(),
                LLMResponse(text="x", usage=Usage(input_tokens=1, cached_input_tokens=0, output_tokens=1)),
                source="chat",
                session_id="s1",
            )
        state = json.loads(usage.usage_state_path(s_cid).read_text(encoding="utf-8"))
        assert "live-1" in state["pending_calls"]
    finally:
        usage.unregister_active_call(s_cid, "live-1")

    # 3. Client lacking max_tokens kwarg is refused fail-closed in employee mode (Agent, triage, memory distill)
    class _NoMaxClient:
        model = "gpt-5-mini"
        base_url = None
        called = False

        def chat(self, messages: list[dict], tools: list[dict]) -> LLMResponse:
            self.called = True
            return LLMResponse(text="oops", usage=Usage(input_tokens=1, cached_input_tokens=0, output_tokens=1))

    s_nomax = _emp_settings(tmp_path / "nomax", budget=10.0, price=price)
    bad_client = _NoMaxClient()
    ag = Agent(bad_client, s_nomax, SessionStore(s_nomax.db_path), all_tools(), confirm_fn=lambda _: True)
    rep = ag.run("hi")
    assert "output limit" in rep.lower() and bad_client.called is False

    with pytest.raises(triggers.BudgetExceededError):
        triage.triage(bad_client, "bug report", settings=s_nomax)
    assert bad_client.called is False

    notes_dir = s_nomax.workspace / "memory"
    notes_dir.mkdir(parents=True, exist_ok=True)
    (notes_dir / (time.strftime("%Y-%m-%d") + ".md")).write_text("note line\n", encoding="utf-8")
    # Default forced note_days=0 disables daily note distill for employees
    assert memory_maintenance.distill(bad_client, s_nomax) is None
    s_nomax_notes = s_nomax.model_copy(update={"memory": s_nomax.memory.model_copy(update={"note_days": 1})})
    with pytest.raises(triggers.BudgetExceededError):
        memory_maintenance.distill(bad_client, s_nomax_notes)
    assert bad_client.called is False

    # 4. triage and memory distill (with note_days > 0) route through serialized_employee_model_call and enforce max_tokens
    seen_max: list[int | None] = []

    class _CapCheckClient:
        model = "gpt-5-mini"
        base_url = "http://127.0.0.1:11434/v1"

        def chat(self, messages: list[dict], tools: list[dict], *, max_tokens: int | None = None) -> LLMResponse:
            seen_max.append(max_tokens)
            return LLMResponse(text="# Memory\n- item", usage=Usage(input_tokens=2000, cached_input_tokens=0, output_tokens=5))

    s_tri = _emp_settings(tmp_path / "tri", budget=2.80, price=price)
    s_tri = s_tri.model_copy(
        update={
            "employee": s_tri.employee.model_copy(update={"max_output_tokens": 333}),
            "memory": s_tri.memory.model_copy(update={"note_days": 1}),
        }
    )
    (s_tri.workspace / "memory").mkdir(parents=True, exist_ok=True)
    (s_tri.workspace / "memory" / (time.strftime("%Y-%m-%d") + ".md")).write_text("note line\n", encoding="utf-8")
    triage.triage(_CapCheckClient(), "bug report", settings=s_tri)
    assert seen_max == [333]
    # Budget is $2.80 with $2.01 spent -> second call projected (~$0.90+ + $2.01 > $2.80) fails closed before chat
    with pytest.raises(triggers.BudgetExceededError):
        memory_maintenance.distill(_CapCheckClient(), s_tri)
    assert seen_max == [333]

    # 5. Cache-write conservative cost estimation (>= 1.25x input rate and ~2 chars/token)
    est = triggers.estimate_employee_call_cost_usd(
        _emp_settings(tmp_path / "est_cw", budget=10.0, price=ModelPrice(input=100.0, cached_input=0.0, output=0.0)),
        [{"role": "user", "content": "a" * 200}],
    )
    # 200 chars -> 100 tokens * 1.25 * $100 / 1e6 = $0.0125
    assert est >= Decimal("0.0125")

    # 6. reconcile_pending_call sealed & unauth book_conservative=False refusal; budget_status corrupt fallback
    s_seal_rec = _emp_settings(tmp_path / "seal_rec", budget=10.0, price=price)
    usage.begin_pending_call(s_seal_rec, call_id="c-sr-1", estimated_max_cost_usd=Decimal("0.10"), session_id="s1")
    with pytest.raises(usage.UsageIntegrityError):
        usage.reconcile_pending_call(s_seal_rec, call_id="c-sr-1", book_conservative=False)
    usage.seal_usage(s_seal_rec)
    with pytest.raises(usage.UsageIntegrityError, match="sealed"):
        usage.reconcile_pending_call(s_seal_rec, call_id="c-sr-1", book_conservative=True)
    assert triggers.budget_status(s_seal_rec)["complete"] is False

    # 7. Employee workspace/state_dir under /Users refused
    with pytest.raises(ValueError, match="/Users or /Volumes"):
        Settings(
            workspace=Path("/Users/alice/ws"),
            state_dir=tmp_path / "st_ws",
            policy=PolicyConfig(shell_sandbox="employee", tool_allowlist=["fs_read"]),
            employee=EmployeeRuntimeConfig(enabled=True, employee_id="e1", name="juno", model_price_usd=price),
        )
    with pytest.raises(ValueError, match="/Users or /Volumes"):
        Settings(
            workspace=tmp_path / "ws_st",
            state_dir=Path("/Users/alice/st"),
            policy=PolicyConfig(shell_sandbox="employee", tool_allowlist=["fs_read"]),
            employee=EmployeeRuntimeConfig(enabled=True, employee_id="e1", name="juno", model_price_usd=price),
        )

    # 8. Element-level corruption inside usage-state.json fails closed as UsageIntegrityError,
    #    and corrupt optional detail token counts fail closed as usage=None.
    from atlas.providers.base import anthropic_usage, openai_usage

    for bad_state in (
        {"version": 1, "months": {"2026-12": 5}, "pending_calls": {}, "reconciled_calls": []},
        {"version": 1, "months": {}, "pending_calls": {"c1": "bad"}, "reconciled_calls": []},
        {"version": 1, "months": {}, "pending_calls": {}, "reconciled_calls": ["bad"]},
    ):
        s_el = _emp_settings(tmp_path / f"el_{len(str(bad_state))}", budget=10.0, price=price)
        (s_el.state_dir / "usage").mkdir(parents=True, exist_ok=True)
        usage.usage_state_path(s_el).write_text(json.dumps(bad_state), encoding="utf-8")
        with pytest.raises(usage.UsageIntegrityError, match="invalid"):
            usage.employee_month_spend(s_el)

    assert openai_usage({"usage": {"prompt_tokens": 10, "completion_tokens": 5, "prompt_tokens_details": {"cached_tokens": -1}}}) is None
    assert anthropic_usage({"usage": {"input_tokens": 10, "output_tokens": 5, "cache_creation_input_tokens": "bad"}}) is None
