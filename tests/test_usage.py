"""Token usage tracking: parsing, recording, totals, estimated cost, and where it shows."""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone
import time
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from atlas import usage
from atlas.agent import Agent
from atlas.agent.session import SessionStore
from atlas.config import ModelPrice, Settings
from atlas.providers.anthropic import AnthropicClient
from atlas.providers.base import LLMResponse, Usage
from atlas.providers.openai_compat import OpenAICompatClient


def _settings(tmp_path: Path, **kw) -> Settings:
    return Settings(workspace=tmp_path / "ws", state_dir=tmp_path / "state", memory_autolog=False, **kw)


def _transport(body: dict) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(200, json=body)))


# --- parsing -----------------------------------------------------------------

def test_openai_usage_is_parsed_with_cached_tokens_split_out():
    body = {
        "choices": [{"message": {"content": "hi"}}],
        "usage": {"prompt_tokens": 5000, "completion_tokens": 300,
                  "prompt_tokens_details": {"cached_tokens": 4000},
                  "completion_tokens_details": {"reasoning_tokens": 250}},
    }
    client = OpenAICompatClient("gpt-5-mini", "https://api.openai.com/v1", "k", client=_transport(body))
    response = client.chat([{"role": "user", "content": "hi"}], [])
    assert response.usage == Usage(input_tokens=1000, cached_input_tokens=4000, output_tokens=300, reasoning_tokens=250)


def test_openai_compatible_server_without_cache_details():
    body = {"choices": [{"message": {"content": "hi"}}], "usage": {"prompt_tokens": 42, "completion_tokens": 7}}
    client = OpenAICompatClient("llama3.1", "http://localhost:11434/v1", client=_transport(body))
    assert client.chat([{"role": "user", "content": "hi"}], []).usage == Usage(42, 0, 7)


def test_anthropic_usage_counts_cache_writes_as_input():
    # T1 rule 4: cache writes are now counted separately (cache_write_tokens), priced at 1.25x input.
    body = {
        "content": [{"type": "text", "text": "hi"}],
        "usage": {"input_tokens": 100, "cache_creation_input_tokens": 50,
                  "cache_read_input_tokens": 3000, "output_tokens": 20},
    }
    client = AnthropicClient("claude-x", "k", client=_transport(body))
    assert client.chat([{"role": "user", "content": "hi"}], []).usage == Usage(100, 3000, 20, cache_write_tokens=50)


@pytest.mark.parametrize("raw", [None, "lots", {"prompt_tokens": "9"}, {"prompt_tokens": -1, "completion_tokens": 2},
                                 {"prompt_tokens": True, "completion_tokens": 1}, {"completion_tokens": 3}])
def test_missing_or_malformed_usage_is_ignored(raw):
    body = {"choices": [{"message": {"content": "hi"}}]}
    if raw is not None:
        body["usage"] = raw
    client = OpenAICompatClient("m", "https://api.openai.com/v1", "k", client=_transport(body))
    assert client.chat([{"role": "user", "content": "hi"}], []).usage is None


# --- recording -----------------------------------------------------------------

class _Client:
    model = "gpt-5-mini"
    base_url = "https://api.openai.com/v1"


def test_record_writes_counts_only_never_content(tmp_path):
    settings = _settings(tmp_path)
    response = LLMResponse(text="the secret plan is X", usage=Usage(10, 20, 30))
    usage.record(settings, _Client(), response, source="chat", session_id="s1")
    files = list((settings.state_dir / "usage").glob("*.jsonl"))
    assert len(files) == 1
    line = files[0].read_text(encoding="utf-8")
    row = json.loads(line)
    assert {k: row[k] for k in ("source", "session_id", "model", "input", "cached", "output")} == {
        "source": "chat", "session_id": "s1", "model": "gpt-5-mini", "input": 10, "cached": 20, "output": 30}
    assert "secret plan" not in line


def test_record_without_usage_or_disabled_writes_nothing(tmp_path):
    settings = _settings(tmp_path)
    usage.record(settings, _Client(), LLMResponse(text="x"), source="chat")
    off = _settings(tmp_path)
    off.usage.enabled = False
    usage.record(off, _Client(), LLMResponse(text="x", usage=Usage(1, 1, 1)), source="chat")
    assert not list((settings.state_dir / "usage").glob("*.jsonl"))


def test_record_never_raises(tmp_path, monkeypatch):
    settings = _settings(tmp_path)
    monkeypatch.setattr(usage, "_append", lambda *a, **k: (_ for _ in ()).throw(OSError("disk full")))
    usage.record(settings, _Client(), LLMResponse(text="x", usage=Usage(1, 1, 1)), source="chat")


# --- totals and cost -----------------------------------------------------------

def test_summary_totals_cost_and_unknown_prices(tmp_path):
    settings = _settings(tmp_path)
    usage.record(settings, _Client(), LLMResponse(text="", usage=Usage(1_000_000, 0, 1_000_000)), source="chat", session_id="a")
    usage.record(settings, _Client(), LLMResponse(text="", usage=Usage(0, 1_000_000, 0)), source="chat", session_id="b")

    class Unknown:
        model = "mystery-model"
        base_url = "https://example.invalid/v1"

    usage.record(settings, Unknown(), LLMResponse(text="", usage=Usage(5, 0, 5)), source="memory")
    s = usage.summary(settings, days=30)
    assert s["total"]["calls"] == 3
    assert s["total"]["input"] == 1_000_005 and s["total"]["cached"] == 1_000_000 and s["total"]["output"] == 1_000_005
    by_model = {m["model"]: m for m in s["models"]}
    # gpt-5-mini default price: $0.25 in, $0.025 cached, $2 out per 1M tokens.
    assert by_model["gpt-5-mini"]["cost_usd"] == pytest.approx(0.25 + 2.0 + 0.025)
    assert by_model["mystery-model"]["cost_usd"] is None
    assert s["total"]["cost_usd"] == pytest.approx(2.275)
    assert s["total"]["cost_complete"] is False
    assert {x["session_id"] for x in s["sessions"]} == {"a", "b"}


def test_local_models_cost_nothing(tmp_path):
    settings = _settings(tmp_path)

    class Local:
        model = "llama3.1"
        base_url = "http://localhost:11434/v1"

    usage.record(settings, Local(), LLMResponse(text="", usage=Usage(500, 0, 500)), source="chat")
    s = usage.summary(settings, days=1)
    assert s["models"][0]["cost_usd"] == 0 and s["models"][0]["local"] is True
    assert s["total"]["cost_complete"] is True


def test_user_prices_override_defaults(tmp_path):
    settings = _settings(tmp_path)
    settings.usage.prices["gpt-5-mini"] = ModelPrice(input=1.0, cached_input=0.0, output=0.0)
    usage.record(settings, _Client(), LLMResponse(text="", usage=Usage(1_000_000, 0, 0)), source="chat")
    assert usage.summary(settings, days=1)["total"]["cost_usd"] == pytest.approx(1.0)


def test_summary_window_and_corrupt_lines(tmp_path):
    settings = _settings(tmp_path)
    folder = settings.state_dir / "usage"
    folder.mkdir(parents=True)
    old = time.time() - 40 * 86400
    month = time.strftime("%Y-%m", time.localtime())
    (folder / f"{month}.jsonl").write_text(
        "not json\n"
        + json.dumps({"ts": old, "source": "chat", "model": "gpt-5-mini", "input": 9, "cached": 0, "output": 9}) + "\n"
        + json.dumps({"ts": time.time(), "source": "chat", "model": "gpt-5-mini", "input": 1, "cached": 0, "output": 1}) + "\n",
        encoding="utf-8")
    s = usage.summary(settings, days=30)
    assert s["total"]["calls"] == 1 and s["total"]["input"] == 1


# --- wiring --------------------------------------------------------------------

class _Scripted:
    model = "gpt-5-mini"
    base_url = "https://api.openai.com/v1"

    def __init__(self, responses):
        self.responses = list(responses)

    def chat(self, messages, tools):
        return self.responses.pop(0)


def test_agent_records_every_model_call_with_its_session(tmp_path):
    settings = _settings(tmp_path)
    store = SessionStore(tmp_path / "s.db")
    from atlas.providers.base import ToolCall
    from atlas.tools.base import Tool
    echo = Tool(name="echoer", description="echo", parameters={"type": "object", "properties": {}},
                risk="safe", func=lambda: "ok")
    client = _Scripted([
        LLMResponse(text=None, tool_calls=[ToolCall(id="1", name="echoer", arguments={})], usage=Usage(100, 0, 10)),
        LLMResponse(text="done", usage=Usage(50, 100, 5)),
    ])
    agent = Agent(client, settings, store, [echo], echo=lambda _s: None, confirm_fn=lambda _q: True)
    agent.run("go")
    s = usage.summary(settings, days=1)
    assert s["total"]["calls"] == 2 and s["total"]["input"] == 150 and s["total"]["output"] == 15
    assert s["sessions"][0]["session_id"] == agent.session_id


def test_usage_api_requires_login_and_returns_totals(tmp_path, monkeypatch):
    from atlas.interfaces.web import build_app
    monkeypatch.setenv("ATLAS_WEB_TOKEN", "usage-token")
    settings = _settings(tmp_path)
    usage.record(settings, _Client(), LLMResponse(text="", usage=Usage(10, 0, 10)), source="chat", session_id="x")
    app = build_app(settings)
    with TestClient(app, base_url="http://127.0.0.1:8765") as client:
        assert client.get("/api/usage").status_code == 401
        r = client.get("/api/usage?days=7", headers={"Authorization": "Bearer usage-token"})
        assert r.status_code == 200
        body = r.json()
        assert body["days"] == 7 and body["total"]["calls"] == 1
        assert client.get("/api/usage?days=0", headers={"Authorization": "Bearer usage-token"}).status_code == 422


def test_cli_usage_prints_totals(tmp_path, monkeypatch):
    from typer.testing import CliRunner
    from atlas import cli
    settings = _settings(tmp_path)
    usage.record(settings, _Client(), LLMResponse(text="", usage=Usage(2000, 0, 500)), source="chat", session_id="x")
    monkeypatch.setattr(cli, "load_settings", lambda: settings)
    out = CliRunner().invoke(cli.app, ["usage", "--days", "7"])
    assert out.exit_code == 0, out.output
    assert "gpt-5-mini" in out.output and "2,000" in out.output and "$" in out.output


def test_reasoning_tokens_are_recorded_and_totalled(tmp_path):
    settings = _settings(tmp_path)
    usage.record(settings, _Client(), LLMResponse(text="", usage=Usage(10, 0, 400, 300)), source="chat")
    usage.record(settings, _Client(), LLMResponse(text="", usage=Usage(10, 0, 100)), source="chat")
    s = usage.summary(settings, days=1)
    assert s["total"]["output"] == 500 and s["total"]["reasoning"] == 300
    assert s["models"][0]["reasoning"] == 300


@pytest.mark.parametrize("bad", [
    {"ts": 1e20}, {"ts": float("inf")}, {"ts": float("-inf")},
    {"ts": float("nan")}, {"ts": "not a timestamp"}, {"ts": "1793491200"},
    {"ts": 1577836799}, {"ts": 1793664001}, {"ts": True},
    {"input": -1}, {"cached": 1.5}, {"output": "2"}, {"input": True},
    {"input": float("inf")}, {"ts": 10**400}, {"input": 10**400},
], ids=["huge-ts", "infinity", "negative-infinity", "nan", "string-ts", "numeric-string-ts",
        "before-2020", "future", "boolean-ts", "negative-count", "fractional-count",
        "string-count", "boolean-count", "infinite-count", "overflow-ts", "overflow-count"])
def test_summary_skips_invalid_rows(tmp_path, monkeypatch, bad):
    now = 1793577600.0  # 2026-11-02 UTC
    monkeypatch.setattr(usage.time, "time", lambda: now)
    settings = _settings(tmp_path)
    good = {"ts": now, "model": "gpt-5-mini", "input": 3, "cached": 5, "output": 7}
    folder = settings.state_dir / "usage"
    folder.mkdir(parents=True)
    path = folder / (time.strftime("%Y-%m", time.localtime(now)) + ".jsonl")
    path.write_text(json.dumps(good) + "\n", encoding="utf-8")
    expected = usage.summary(settings, days=3000)
    path.write_text(json.dumps({**good, **bad}) + "\n" + json.dumps(good) + "\n", encoding="utf-8")
    assert usage.summary(settings, days=3000) == expected


@pytest.mark.parametrize("priced", [True, False], ids=["priced", "unpriced"])
@pytest.mark.parametrize("local_first", [True, False], ids=["local-first", "remote-first"])
def test_summary_separates_local_and_remote_same_model(tmp_path, priced, local_first):
    settings = _settings(tmp_path)
    if priced:
        settings.usage.prices["llama3.1"] = ModelPrice(input=2, cached_input=1, output=3)

    class Local:
        model = "llama3.1"
        base_url = "http://localhost:11434/v1"

    class Remote:
        model = "llama3.1"
        base_url = "https://example.invalid/v1"

    clients = [Local(), Remote()] if local_first else [Remote(), Local()]
    for client in clients:
        usage.record(settings, client, LLMResponse(text="", usage=Usage(1_000_000, 1_000_000, 1_000_000)), source="chat")
    result = usage.summary(settings, days=1)
    assert len(result["models"]) == 2
    by_local = {row["local"]: row for row in result["models"]}
    assert by_local[True]["cost_usd"] == 0
    assert by_local[True]["priced"] is True
    assert by_local[True]["cost_complete"] is True
    assert by_local[False]["cost_usd"] == (6 if priced else None)
    assert by_local[False]["priced"] is priced
    assert by_local[False]["cost_complete"] is priced
    for row in result["models"]:
        assert row["model"] == "llama3.1" and row["calls"] == 1
        assert (row["input"], row["cached"], row["output"]) == (1_000_000,) * 3


@pytest.mark.skipif(not hasattr(time, "tzset"), reason="Requires time.tzset; unavailable on Windows")
@pytest.mark.parametrize("year, month, filename", [(2026, 11, "2026-10.jsonl"), (2027, 1, "2026-12.jsonl")])
def test_summary_reads_previous_month_after_timezone_change(tmp_path, monkeypatch, year, month, filename):
    settings = _settings(tmp_path)
    original_tz = os.environ.get("TZ")
    # November: 23:00 October 31 in New York is 03:00 November 1 UTC.
    # January also exercises the scan's year rollover.
    recorded = datetime(year, month, 1, 4 if month == 1 else 3, tzinfo=timezone.utc).timestamp()
    try:
        os.environ["TZ"] = "America/New_York"
        time.tzset()
        monkeypatch.setattr(usage.time, "time", lambda: recorded)
        usage.record(settings, _Client(), LLMResponse(text="", usage=Usage(3, 5, 7)), source="chat")
        # Same local file, but outside the eventual one-day window.
        monkeypatch.setattr(usage.time, "time", lambda: recorded - 3 * 3600)
        usage.record(settings, _Client(), LLMResponse(text="", usage=Usage(100, 0, 0)), source="chat")
        assert (settings.state_dir / "usage" / filename).is_file()
        os.environ["TZ"] = "UTC"
        time.tzset()
        monkeypatch.setattr(usage.time, "time", lambda: recorded + 23 * 3600)
        result = usage.summary(settings, days=1)
        assert result["total"]["calls"] == 1
        assert (result["total"]["input"], result["total"]["cached"], result["total"]["output"]) == (3, 5, 7)
    finally:
        if original_tz is None:
            os.environ.pop("TZ", None)
        else:
            os.environ["TZ"] = original_tz
        time.tzset()


def test_summary_sorts_models_by_all_tokens_including_cached(tmp_path):
    settings = _settings(tmp_path)

    class Cached:
        model = "cached-model"
        base_url = "https://example.invalid/v1"

    class Uncached:
        model = "uncached-model"
        base_url = "https://example.invalid/v1"

    usage.record(settings, Uncached(), LLMResponse(text="", usage=Usage(50, 0, 50)), source="chat", session_id="uncached")
    usage.record(settings, Cached(), LLMResponse(text="", usage=Usage(1, 1000, 1)), source="chat", session_id="cached")
    result = usage.summary(settings, days=1)
    assert [row["session_id"] for row in result["sessions"]] == ["cached", "uncached"]
    assert [row["model"] for row in result["models"]] == ["cached-model", "uncached-model"]


def test_record_with_invalid_settings_writes_nothing(tmp_path, monkeypatch):
    appended = []
    monkeypatch.setattr(usage, "_append", lambda *args, **kwargs: appended.append(args))
    monkeypatch.chdir(tmp_path)
    usage.record(None, _Client(), LLMResponse(text="", usage=Usage(1, 2, 3)), source="chat")
    assert appended == []
    assert not list(tmp_path.rglob("*.jsonl"))


def test_record_with_broken_usage_property_writes_nothing(tmp_path, monkeypatch):
    class BrokenResponse:
        @property
        def usage(self):
            raise ValueError("malformed response")

    settings = _settings(tmp_path)
    usage.record(settings, _Client(), BrokenResponse(), source="chat")
    assert not list((settings.state_dir / "usage").glob("*.jsonl"))


def test_is_local_malformed_url_returns_false():
    assert usage.is_local("http://[::1") is False
