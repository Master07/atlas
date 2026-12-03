"""Section 5: the installed app (rule 10), served side."""
from __future__ import annotations

import json

from fastapi.testclient import TestClient

from atlas.config import Settings


class Runner:
    def run(self, text, **kwargs):
        return "ok"

    def reset(self):
        pass


def client(tmp_path, monkeypatch):
    monkeypatch.setenv("ATLAS_WEB_TOKEN", "test-secret")
    s = Settings(workspace=tmp_path / "ws", state_dir=tmp_path / "state")
    from atlas.interfaces.web import build_app

    return TestClient(build_app(s, runner=Runner()), base_url="http://127.0.0.1:8765")


def test_manifest_same_origin(tmp_path, monkeypatch):
    r = client(tmp_path, monkeypatch).get("/manifest.webmanifest")
    assert r.status_code == 200
    data = json.loads(r.text)
    assert data["start_url"].startswith("/")
    assert data["scope"] == "/"
    assert data["display"] == "standalone"


def test_service_worker_caches_only_shell(tmp_path, monkeypatch):
    r = client(tmp_path, monkeypatch).get("/sw.js")
    assert r.status_code == 200
    assert "startsWith('/api/')" in r.text  # API requests pass straight through
    # the fixed cache list itself holds no API path
    import re

    shell = re.search(r"const SHELL = \[([^\]]*)\]", r.text)
    assert shell and "/api/" not in shell.group(1)
    assert "Atlas has something for you" in r.text


def test_service_worker_cache_name_carries_the_build(tmp_path, monkeypatch):
    r = client(tmp_path, monkeypatch).get("/sw.js")
    assert r.status_code == 200
    assert "__ATLAS_BUILD__" not in r.text  # the server fills the build in
    import re

    cache = re.search(r"const CACHE = '([^']+)'", r.text)
    assert cache and cache.group(1).startswith("atlas-shell-")
    assert cache.group(1) != "atlas-shell-v1"
    # a page load asks the network first, so an old shell cannot stick
    assert "navigate" in r.text


def test_icon_served(tmp_path, monkeypatch):
    r = client(tmp_path, monkeypatch).get("/icon.svg")
    assert r.status_code == 200
    assert "<svg" in r.text
