from __future__ import annotations

import json

import httpx

from atlas.providers.anthropic import AnthropicClient
from atlas.providers.base import ToolCall, ToolSpec
from atlas.providers.openai_compat import OpenAICompatClient


def openai_client(handler) -> OpenAICompatClient:
    return OpenAICompatClient(
        model="test-model",
        base_url="http://localhost/v1",
        api_key="k",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )


def test_openai_compat_shapes_tools_and_parses_calls() -> None:
    captured: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["body"] = json.loads(request.content)
        captured["auth"] = request.headers.get("authorization")
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": None,
                            "tool_calls": [
                                {
                                    "id": "call_1",
                                    "type": "function",
                                    "function": {"name": "fs_list", "arguments": '{"path": "."}'},
                                }
                            ],
                        }
                    }
                ]
            },
        )

    client = openai_client(handler)
    response = client.chat(
        [{"role": "user", "content": "list files"}],
        [ToolSpec("fs_list", "list files", {"type": "object"})],
    )

    assert captured["url"].endswith("/chat/completions")
    assert captured["auth"] == "Bearer k"
    assert captured["body"]["tools"][0]["function"]["name"] == "fs_list"
    assert response.tool_calls[0].name == "fs_list"
    assert response.tool_calls[0].arguments == {"path": "."}


def test_openai_compat_handles_plain_text() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"choices": [{"message": {"content": "hi there"}}]})

    response = openai_client(handler).chat([{"role": "user", "content": "hi"}], [])
    assert response.text == "hi there"
    assert response.tool_calls == []


def test_anthropic_extracts_system_and_maps_tool_results() -> None:
    captured: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["body"] = json.loads(request.content)
        captured["version"] = request.headers.get("anthropic-version")
        return httpx.Response(
            200,
            json={
                "content": [
                    {"type": "text", "text": "let me check"},
                    {"type": "tool_use", "id": "tu_1", "name": "fs_list", "input": {"path": "."}},
                ]
            },
        )

    client = AnthropicClient(
        model="claude-test",
        api_key="k",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    response = client.chat(
        [
            {"role": "system", "content": "you are atlas"},
            {"role": "user", "content": "list"},
        ],
        [ToolSpec("fs_list", "list files", {"type": "object"})],
    )

    assert captured["version"] == "2023-06-01"
    assert captured["body"]["system"] == "you are atlas"
    assert captured["body"]["tools"][0]["input_schema"] == {"type": "object"}
    assert response.text == "let me check"
    assert response.tool_calls[0].arguments == {"path": "."}


def test_anthropic_merges_parallel_tool_results_into_one_user_message() -> None:
    client = AnthropicClient(model="claude-test", api_key="k")
    messages = [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": "do two things"},
        {
            "role": "assistant",
            "content": "",
            "tool_calls": [
                ToolCall(id="a", name="t1", arguments={}),
                ToolCall(id="b", name="t2", arguments={}),
            ],
        },
        {"role": "tool", "tool_call_id": "a", "name": "t1", "content": "r1"},
        {"role": "tool", "tool_call_id": "b", "name": "t2", "content": "r2"},
    ]

    system_parts, wire = client._convert(messages)

    assert system_parts == ["sys"]
    assert [m["role"] for m in wire] == ["user", "assistant", "user"]
    results = wire[2]["content"]
    assert {b["tool_use_id"] for b in results} == {"a", "b"}
    assert all(b["type"] == "tool_result" for b in results)
