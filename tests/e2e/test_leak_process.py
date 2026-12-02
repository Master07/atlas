"""Real CLI/web process sweep. Run with the browser suite on the lead machine.

No external provider: every HTTP model call goes to the loopback fixture.
The child bootstrap only redirects the provider and installs a throwing tool;
the real CLI, server, agent, event transport and static UI run unchanged.
"""
import datetime
import http.server
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time
import urllib.parse

import httpx
import pytest
from playwright.sync_api import expect, sync_playwright

from .conftest import new_session, _BROWSER_CACHE

pytestmark = pytest.mark.browser
REPLY_SECRET = "sk-" + "d" * 48
TOOL_SECRET = "sk-" + "e" * 48
PLAIN = "plain secret/with+chars"
KEY = "AbCdEf12-AbCdEf12-AbCdEf12"
PREFIXED = "sk-abcdefgh12345678ijklmnop90123456"
UUID = "3f2a9c1e-77b4-4d1a-9a0e-5c6b7d8e9f01"
BASE64 = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
CASES = [
    ('api_key="abcd1234\nefgh5678\nijkl9012"', ["abcd1234", "efgh5678", "ijkl9012"]),
    ("api_key='abcd1234\nefgh5678\nijkl9012'", ["abcd1234", "efgh5678", "ijkl9012"]),
    ("sk-abcdefgh\n12345678\nijklmnop\n90123456", [PREFIXED, "abcdefgh", "12345678", "ijklmnop", "90123456"]),
    ("api_key=abcd1234\nefgh5678\nijkl9012", ["abcd1234", "efgh5678", "ijkl9012"]),
    (f'<input name="api_key" value="{KEY}">', [KEY]),
    (json.dumps({"api_key": KEY}), [KEY]),
    ("random " + KEY + " end", [KEY]),
    ("invalid credential " + UUID + " for project", [UUID]),
    ("upstream said: " + BASE64 + " rejected", [BASE64]),
    ("https://user:hunter2Secret99@proxy.example/v1", ["hunter2Secret99"]),
    (urllib.parse.quote_plus(PLAIN), [PLAIN, urllib.parse.quote_plus(PLAIN)]),
    ("".join(f"%{b:02X}" for b in REPLY_SECRET.encode()), [REPLY_SECRET, "".join(f"%{b:02X}" for b in REPLY_SECRET.encode())]),
    ('{"api_key":"' + "".join(f"\\u{ord(c):04x}" for c in KEY) + '"}', [KEY]),
]

BOOTSTRAP = r"""
import datetime, os
from atlas.providers import registry
from atlas.providers.errors import register_secret
from atlas.tools.base import Tool, _REGISTRY
registry.PROVIDERS["openai"]["base_url"] = os.environ["P3C_PROVIDER"]
register_secret("plain secret/with+chars")
def broken():
    raise RuntimeError(os.environ.get("P3C_TOOL_ERROR", "sk-" + "e"*48))
_REGISTRY["p3c_broken"] = Tool("p3c_broken", "Local leak test", {"type":"object","properties":{}}, "safe", broken)
from atlas import cli
from atlas.config import load_settings
from atlas.skills.model import build_skill
from atlas.skills.store import SkillStore
settings = load_settings()
SkillStore(settings).save(build_skill("demo", "Demo", "Body"))
settings.memory_dir.mkdir(parents=True, exist_ok=True)
(settings.memory_dir / (datetime.date.today().isoformat()+".md")).write_text("did stuff")
if os.environ.get("P3C_RUNTIME"):
    class Client:
        def chat(self, *a, **k):
            raise RuntimeError(os.environ.get("P3C_TOOL_ERROR", "sk-" + "e"*48))
    cli.build_client = lambda *a, **k: Client()
cli.main()
"""


def assert_no_windows(text, secrets):
    for secret in secrets:
        for i in range(len(secret) - 7):
            assert secret[i:i+8] not in text, "Planted eight-character window leaked"


@pytest.fixture
def real_process(tmp_path):
    mode = {"index": 0, "kind": "error"}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            kind = mode["kind"]
            status = 200
            if kind == "error":
                status = 400
                payload = {"error": {"message": "Invalid credential " + CASES[mode["index"]][0] + " for this project"}}
            elif kind == "reply":
                payload = {"choices": [{"message": {"content": REPLY_SECRET}}]}
            elif body["messages"][-1]["role"] == "tool":
                payload = {"choices": [{"message": {"content": "Tool finished"}}]}
            else:
                payload = {"choices": [{"message": {"content": None, "tool_calls": [{
                    "id": "broken", "type": "function",
                    "function": {"name": "p3c_broken", "arguments": "{}"},
                }]}}]}
            data = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass

    provider = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=provider.serve_forever, daemon=True)
    thread.start()
    env = {k: v for k, v in os.environ.items() if k not in
           {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "ATLAS_PLATFORM", "ATLAS_CONFIG"}}
    for name in ("HOME", "USERPROFILE", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "APPDATA", "LOCALAPPDATA"):
        path = tmp_path / name
        path.mkdir()
        env[name] = str(path)
    state, workspace = tmp_path / "state", tmp_path / "workspace"
    config = tmp_path / "config.toml"
    config.write_text(f'provider = "openai"\nmodel = "demo"\nworkspace = "{workspace.as_posix()}"\nstate_dir = "{state.as_posix()}"\nmemory_autolog = false\n')
    env.update(ATLAS_CONFIG=str(config), PYTHON_KEYRING_BACKEND="keyring.backends.null.Keyring",
               OPENAI_API_KEY=REPLY_SECRET, ATLAS_WEB_TOKEN="local-sweep-login",
               P3C_TOOL_ERROR='api_key="abcd1234\nefgh5678\nijkl9012"',
               P3C_PROVIDER=f"http://127.0.0.1:{provider.server_port}/v1",
               PYTHONPATH=str(Path(__file__).resolve().parents[2] / "src"),
               NO_PROXY="127.0.0.1,localhost")
    command = [sys.executable, "-c", BOOTSTRAP]
    # Reserve then release: run_web itself must bind, just as in actual use.
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    log = (tmp_path / "web-output.txt").open("w+")
    process = subprocess.Popen(command + ["web", "--port", str(port)], cwd=tmp_path, env=env,
                               stdout=log, stderr=subprocess.STDOUT)
    base = f"http://127.0.0.1:{port}"
    client = httpx.Client(base_url=base, headers={"Authorization": "Bearer local-sweep-login"}, trust_env=False)
    try:
        for _ in range(200):
            if process.poll() is not None:
                pytest.fail("web process stopped before readiness")
            try:
                if client.get("/api/health").status_code == 200:
                    break
            except httpx.ConnectError:
                pass
            time.sleep(.05)
        else:
            pytest.fail("web process did not become ready")
        yield mode, client, env, command, base, state, log
    finally:
        client.close()
        process.terminate()
        try:
            process.wait(10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(5)
        log.close()
        provider.shutdown()
        provider.server_close()
        thread.join(5)


def test_every_format_real_process_sse_dom_http_cli(real_process, tmp_path, monkeypatch):
    mode, client, env, command, base, state, log = real_process
    secrets = [secret for _, values in CASES for secret in values] + [REPLY_SECRET, TOOL_SECRET]
    captured = []

    def cli(args, runtime=False):
        result = subprocess.run(command + args, input="A test skill\n", text=True, encoding="utf-8",
                                capture_output=True, timeout=20, cwd=tmp_path,
                                env=dict(env, **({"P3C_RUNTIME": "1"} if runtime else {})))
        captured.extend((result.stdout, result.stderr))
        assert_no_windows(result.stdout + result.stderr, secrets)
        assert "Traceback" not in result.stdout + result.stderr
        return result

    monkeypatch.setenv("PLAYWRIGHT_BROWSERS_PATH", str(_BROWSER_CACHE))
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        try:
            page = browser.new_page()
            page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(base + "/") else r.abort())
            page.goto(base + "/#token=local-sweep-login")
            expect(page.get_by_role("navigation", name="Main")).to_be_visible()
            for kind, index in [("error", i) for i in range(len(CASES))] + [("reply", 0), ("tool", 0)]:
                mode.update(kind=kind, index=index)
                response = client.post("/api/run", json={"instruction": "hi"})
                assert response.status_code == 200
                captured.append(response.text)
                sid = new_session(page)
                frames, ready, done = [], threading.Event(), threading.Event()
                errors = []

                def read_events():
                    try:
                        with client.stream("GET", "/api/events", params={"session": sid}, headers={"Last-Event-ID": "0"}, timeout=15) as response:
                            response.raise_for_status()
                            ready.set()
                            for line in response.iter_lines():
                                frames.append(line)
                                if line.startswith("data: "):
                                    event = json.loads(line[6:])
                                    if event.get("session_id") == sid and event["kind"] in {"done", "error"}:
                                        break
                    except BaseException as exc:
                        errors.append(exc)
                    finally:
                        done.set()

                reader = threading.Thread(target=read_events)
                reader.start()
                assert ready.wait(10)
                page.get_by_label("Message Atlas").fill("hi")
                page.get_by_role("button", name="Send", exact=True).click()
                assert done.wait(15)
                reader.join(2)
                assert not errors, errors
                terminal = [json.loads(line[6:]) for line in frames if line.startswith("data: ")]
                assert any(e.get("session_id") == sid and e["kind"] == ("error" if kind == "error" else "done") for e in terminal)
                history = client.get(f"/api/sessions/{sid}")
                assert history.status_code == 200
                expect(page.get_by_label("Message Atlas")).to_be_enabled()
                # An error renders as `.message.error`; a reply or tool run as `.message.assistant`.
                expect(page.locator(".message.error" if kind == "error" else ".message.assistant").last).to_be_visible()
                captured.extend(("\n".join(frames), page.locator("body").inner_text(),
                                 history.text,
                                 client.get("/api/approvals").text,
                                 client.get("/api/audit").text))
                for args in (["run", "hi"], ["teach"], ["skills", "test", "demo"], ["maintain-memory"], ["triage", "report"]):
                    cli(args)
                assert_no_windows("\n".join(captured), secrets)
            for args in (["teach"], ["skills", "test", "demo"], ["maintain-memory"], ["triage", "report"]):
                result = cli(args, runtime=True)
                assert result.returncode == 1
        finally:
            browser.close()
    log.flush()
    log.seek(0)
    captured.append(log.read())
    for name in ("audit.jsonl", "approvals.log"):
        path = state / name
        if path.exists():
            captured.append(path.read_text())
    assert_no_windows("\n".join(captured), secrets)
