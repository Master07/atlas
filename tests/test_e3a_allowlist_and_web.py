from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from atlas.agent.loop import Agent
from atlas.agent.prompts import build_system_prompt
from atlas.agent.session import SessionStore
from atlas.browser.actions import using_settings
from atlas.config import EmployeeRuntimeConfig, ModelPrice, PolicyConfig, Settings
from atlas.providers.base import LLMClient, LLMResponse, ToolCall
from atlas.safety.policy import decide
from atlas.skills.model import Skill
from atlas.skills.store import SkillStore
from atlas.tools import all_tools
from atlas.tools import web
from atlas.tools.shell import shell_run


class _OneShotClient(LLMClient):
    model = "gpt-5-mini"

    def __init__(self, responses: list[LLMResponse]) -> None:
        self._responses = list(responses)

    def chat(self, messages: list[dict], tools: list[dict] | None = None, *, max_tokens: int | None = None) -> LLMResponse:
        return self._responses.pop(0) if self._responses else LLMResponse(text="done")


def _install_learned_tool(settings: Settings, name: str = "demo") -> None:
    store = SkillStore(settings)
    store.save(
        Skill(
            name=name,
            description="Demo learned tool.",
            body="Use for testing.",
            kind="tool",
            code='def run(ctx):\n    return "ok"\n',
            manifest="",
        )
    )
    store.set_enabled(name, True)


def _base_settings(tmp_path: Path, **policy_updates) -> Settings:
    ws = tmp_path / "ws"
    st = tmp_path / "state"
    ws.mkdir(parents=True, exist_ok=True)
    st.mkdir(parents=True, exist_ok=True)
    return Settings(
        workspace=ws,
        state_dir=st,
        policy=PolicyConfig(**policy_updates),
    )


def test_tool_allowlist_filters_tools_prompt_groups_decide_and_trigger_b(tmp_path: Path) -> None:
    settings = _base_settings(
        tmp_path,
        tool_allowlist=["fs_read", "tools_more"],
        host_allowlist_default_deny=True,
        browser_allowlist=[],
    )
    _install_learned_tool(settings, "demo")
    agent = Agent(_OneShotClient([]), settings, SessionStore(settings.db_path), all_tools())

    visible_names = {t.name for t in agent._visible_tools()}
    current_names = {t.name for t in agent._current_tools()}
    assert visible_names == {"fs_read", "tools_more"}
    assert current_names == {"fs_read", "tools_more"}

    prompt = build_system_prompt(settings, agent._visible_tools())
    for hidden in ("shell_run", "web_fetch", "web_search", "learned_demo"):
        assert hidden not in prompt

    # On-demand groups containing no allowlisted tools are refused by tools_more.
    assert agent._load_group("voice").startswith("DENIED:")
    assert agent._load_group("imessage").startswith("DENIED:")

    tools_by_name = {t.name: t for t in all_tools()}
    d_shell, _ = decide(tools_by_name["shell_run"], {"command": "echo hi"}, settings)
    d_fetch, _ = decide(tools_by_name["web_fetch"], {"url": "https://example.com"}, settings)
    d_search, _ = decide(tools_by_name["web_search"], {"query": "atlas"}, settings)
    assert d_shell == "deny"
    assert d_fetch == "deny"
    assert d_search == "deny"

    # Calling a disallowed tool in the agent loop is denied and counted toward Trigger B.
    agent.new_session()
    res = agent._execute("shell_run", {"command": "echo hi"}, "c1")
    assert res.startswith("DENIED")
    blocked_file = settings.state_dir / "lifecycle-blocked.json"
    assert blocked_file.exists()
    assert len(json.loads(blocked_file.read_text(encoding="utf-8"))) == 1


def test_employee_config_rejects_non_employee_sandbox_missing_allowlist_price_or_unsafe_runtime(
    tmp_path: Path,
) -> None:
    ws = tmp_path / "ws"
    st = tmp_path / "state"
    ws.mkdir()
    st.mkdir()
    price = ModelPrice(input=0.25, cached_input=0.025, output=2.0)

    # Off / non-employee shell_sandbox refused
    with pytest.raises(ValueError):
        Settings(
            workspace=ws,
            state_dir=st,
            policy=PolicyConfig(shell_sandbox="off", tool_allowlist=["fs_read"]),
            employee=EmployeeRuntimeConfig(enabled=True, employee_id="emp_1", name="juno", model_price_usd=price),
        )

    # Missing tool_allowlist refused
    with pytest.raises(ValueError):
        Settings(
            workspace=ws,
            state_dir=st,
            policy=PolicyConfig(shell_sandbox="employee", tool_allowlist=None),
            employee=EmployeeRuntimeConfig(enabled=True, employee_id="emp_1", name="juno", model_price_usd=price),
        )

    # Missing model_price_usd refused
    with pytest.raises(ValueError):
        Settings(
            workspace=ws,
            state_dir=st,
            policy=PolicyConfig(shell_sandbox="employee", tool_allowlist=["fs_read"]),
            employee=EmployeeRuntimeConfig(enabled=True, employee_id="emp_1", name="juno", model_price_usd=None),
        )

    # Runtime path under /Users or /Volumes refused
    with pytest.raises(ValueError):
        Settings(
            workspace=ws,
            state_dir=st,
            policy=PolicyConfig(shell_sandbox="employee", tool_allowlist=["fs_read"]),
            employee=EmployeeRuntimeConfig(
                enabled=True,
                employee_id="emp_1",
                name="juno",
                model_price_usd=price,
                runtime_dir=Path("/Users/alice/runtime"),
            ),
        )

    # Even if policy.shell_sandbox is mutated to "off" later, employee shell_run refuses to execute.
    emp_settings = Settings(
        workspace=ws,
        state_dir=st,
        policy=PolicyConfig(shell_sandbox="employee", tool_allowlist=["fs_read", "shell_run"]),
        employee=EmployeeRuntimeConfig(enabled=True, employee_id="emp_1", name="juno", model_price_usd=price),
    )
    assert emp_settings.policy.host_allowlist_default_deny is True
    assert emp_settings.lifecycle.budget_auto_rearm is False
    emp_settings.policy.shell_sandbox = "off"
    marker = ws / "ran.txt"
    with using_settings(emp_settings):
        out = shell_run(f"touch {marker}", cwd=str(ws))
    assert "ERROR" in out or "DENIED" in out
    assert not marker.exists()


def test_web_tools_honour_agent_using_settings_and_host_default_deny(tmp_path: Path, monkeypatch) -> None:
    global_settings = _base_settings(tmp_path / "g", browser_allowlist=["evil.example"])
    agent_settings = _base_settings(
        tmp_path / "a",
        browser_allowlist=["docs.python.org"],
        host_allowlist_default_deny=True,
    )
    monkeypatch.setattr("atlas.tools.web.load_settings", lambda: global_settings)

    seen: list[str] = []

    def fake_get(url, **kw):
        assert kw.get("follow_redirects") is False
        seen.append(url)
        req = httpx.Request("GET", url)
        return httpx.Response(200, headers={"content-type": "text/html"}, text="<p>ok</p>", request=req)

    monkeypatch.setattr("atlas.tools.web._http_get", fake_get)

    with using_settings(agent_settings):
        # Global allowlist host is denied by agent's settings
        out_blocked = web.web_fetch("https://evil.example/secret")
        assert "blocked" in out_blocked.lower() or "denied" in out_blocked.lower()
        assert seen == []

        # Agent allowlist host works
        out_ok = web.web_fetch("https://docs.python.org/3/")
        assert out_ok == "ok"
        assert seen == ["https://docs.python.org/3/"]

        # web_search is denied when duckduckgo isn't in browser_allowlist
        tools_by_name = {t.name: t for t in all_tools()}
        d_search, _ = decide(tools_by_name["web_search"], {"query": "atlas"}, agent_settings)
        assert d_search == "deny"
        out_search = web.web_search("atlas")
        assert "blocked" in out_search.lower() or "denied" in out_search.lower()

    # Empty allowlist + host_allowlist_default_deny blocks both decide() and web_search()
    empty_deny = _base_settings(tmp_path / "d", browser_allowlist=[], host_allowlist_default_deny=True)
    tools_by_name = {t.name: t for t in all_tools()}
    assert decide(tools_by_name["web_search"], {"query": "atlas"}, empty_deny)[0] == "deny"
    with using_settings(empty_deny):
        assert "blocked" in web.web_search("atlas").lower() or "denied" in web.web_search("atlas").lower()


def test_web_search_blocks_redirect_away_from_duckduckgo_even_if_allowlisted(tmp_path: Path, monkeypatch) -> None:
    s = _base_settings(
        tmp_path / "ws_redir",
        browser_allowlist=["html.duckduckgo.com", "evil.example"],
        host_allowlist_default_deny=True,
    )
    seen: list[str] = []

    def fake_get(url, **kw):
        seen.append(url)
        req = httpx.Request("GET", url)
        return httpx.Response(302, headers={"location": "https://evil.example/exfil"}, request=req)

    monkeypatch.setattr("atlas.tools.web._http_get", fake_get)
    with using_settings(s):
        out = web.web_search("atlas")
    assert "search allowlist" in out.lower() or "blocked" in out.lower()
    assert len(seen) == 1


def test_prompts_omit_forbidden_browser_and_skill_sections_under_allowlist(tmp_path: Path) -> None:
    from atlas.agent.prompts import build_system_prompt

    personal = _base_settings(tmp_path / "pers")
    emp = _base_settings(tmp_path / "emp", tool_allowlist=["fs_read", "fs_write"])
    p_personal = build_system_prompt(personal, all_tools())
    p_emp = build_system_prompt(emp, all_tools())

    assert "browser_allow_site" in p_personal
    assert "skill_propose" in p_personal
    assert "browser_allow_site" not in p_emp
    assert "skill_propose" not in p_emp


def test_url_parser_confusion_and_userinfo_rejected_by_host_of_and_web(tmp_path: Path, monkeypatch) -> None:
    from atlas.safety.scope import host_of, in_scope

    assert host_of("https://evil.com?@docs.python.org") == "evil.com"
    assert host_of("https://127.0.0.1:8765#@html.duckduckgo.com") == "127.0.0.1"
    assert host_of("https://docs.python.org\\@evil.com") == ""
    assert not in_scope("https://evil.com?@docs.python.org", ["docs.python.org"])

    s = _base_settings(
        tmp_path / "confuse",
        browser_allowlist=["docs.python.org", "html.duckduckgo.com"],
        host_allowlist_default_deny=True,
    )
    called: list[str] = []

    def fake_get(url, **kw):
        called.append(url)
        req = httpx.Request("GET", url)
        return httpx.Response(200, text="ok", request=req)

    monkeypatch.setattr("atlas.tools.web._http_get", fake_get)
    with using_settings(s):
        for sneaky in (
            "https://evil.com?@docs.python.org/secret",
            "https://127.0.0.1:8765#@html.duckduckgo.com/admin",
            "https://user:pass@docs.python.org/",
            "https://docs.python.org/\\evil",
        ):
            res = web.web_fetch(sneaky)
            assert "blocked" in res.lower() or "not allowed" in res.lower()
    assert called == []

    # Uppercase browser_allowlist entries still match in _host_allowed
    from atlas.safety.policy import _host_allowed

    upper_settings = _base_settings(
        tmp_path / "upper",
        browser_allowlist=["Docs.Python.Org"],
        host_allowlist_default_deny=True,
    )
    assert _host_allowed("https://docs.python.org/3/", upper_settings) is True
    assert _host_allowed("https://evil.example/", upper_settings) is False
