"""The happy path for every ctx API, through the real checker and the real runner.

The checker once rejected ctx.http (its name matched the dangerous-module list), so no tool could use the
network, and no test noticed: the runner tests skip the checker on purpose and the browser tests used files.
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from atlas.config import Settings
from atlas.skills.runner import run_tool
from atlas.skills.tool import build_tool


@pytest.fixture
def device():
    state = {"brightness": 100}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            state["brightness"] = body["brightness"]
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps(state).encode())

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1], state
    server.shutdown()


CODE = '''import json

def run(ctx, brightness: int):
    reply = ctx.http.post("http://127.0.0.1:{port}/lights/1", json.dumps({{"brightness": brightness}}))
    ctx.log("set brightness")
    ctx.fs.write("reports/lights.txt", reply, True)
    return "now at " + str(json.loads(reply)["brightness"])
'''


@pytest.mark.runner_os
def test_a_network_tool_passes_the_checker_and_runs(tmp_path, device):
    port, state = device
    settings = Settings(workspace=tmp_path / "ws", state_dir=tmp_path / "state", memory_autolog=False)
    (tmp_path / "ws" / "reports").mkdir(parents=True)
    tool = build_tool("lights", "Dim the light.", {"brightness": {"type": "number"}}, CODE.format(port=port),
                      '[permissions]\nhosts = ["127.0.0.1"]\nwrite_paths = ["reports"]\n', "When asked to dim.")
    result = run_tool(settings, tool, {"brightness": 30}, confirm=lambda q: True, session_id="t")
    assert result == "now at 30"
    assert state["brightness"] == 30
    assert json.loads((tmp_path / "ws" / "reports" / "lights.txt").read_text())["brightness"] == 30


@pytest.mark.runner_os
def test_a_network_request_card_shows_the_full_address_and_the_data(tmp_path, device):
    # Found in the lead's demo: the card showed only the host, so the user approved sending data blind.
    port, state = device
    settings = Settings(workspace=tmp_path / "ws", state_dir=tmp_path / "state", memory_autolog=False)
    (tmp_path / "ws").mkdir()
    code = ('import json\n\ndef run(ctx, brightness: int):\n'
            f'    return ctx.http.post("http://127.0.0.1:{port}/lights/1?room=living", '
            'json.dumps({"brightness": brightness}))\n')
    tool = build_tool("lights", "Dim the light.", {"brightness": {"type": "number"}}, code,
                      '[permissions]\nhosts = ["127.0.0.1"]\n', "When asked to dim.")
    previews = []
    run_tool(settings, tool, {"brightness": 30}, confirm=lambda q: previews.append(json.loads(q)) or True,
             session_id="t")
    assert previews, "the request should have asked for approval"
    p = previews[0]
    assert p["operation"] == "send data"
    assert p["target"] == f"http://127.0.0.1:{port}/lights/1?room=living"
    assert '"brightness": 30' in p["content"]
