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
    assert "/api/" not in r.text.split("fetch")[0] or "startsWith('/api/')" in r.text
    # the fixed cache list itself holds no API path
    head = r.text.split("addEventListener('fetch'")[0]
    assert "/api/" not in head.replace("'/api/'", "").replace('"/api/"', "")
    assert "Atlas has something for you" in r.text


def test_icon_served(tmp_path, monkeypatch):
    r = client(tmp_path, monkeypatch).get("/icon.svg")
    assert r.status_code == 200
    assert "<svg" in r.text
