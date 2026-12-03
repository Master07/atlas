"""Section 1 (rules 1, 2, 3, 5): the settings feed in plain groups."""
from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from atlas.config import Settings


def _settings(tmp_path: Path, **kw) -> Settings:
    ws = tmp_path / "ws"
    ws.mkdir(exist_ok=True)
    return Settings(workspace=ws, state_dir=tmp_path / "state", **kw)


def _client(settings: Settings):
    from atlas.interfaces.web import build_app

    app = build_app(settings)
    return app, TestClient(app, base_url="http://127.0.0.1:8765",
                           headers={"Authorization": "Bearer " + app.state.auth.token})


# Rule 1: the feed names the workspace.
def test_policy_feed_names_workspace(tmp_path):
    settings = _settings(tmp_path)
    _app, client = _client(settings)
    body = client.get("/api/policy").json()
    assert body["workspace"] == str(settings.workspace)


# Rule 2: the sandbox line never claims more than is true.
@pytest.mark.parametrize("mode,platform,has_exec,has_bwrap,wrapped", [
    ("off", "darwin", True, False, False),
    ("off", "linux", False, True, False),
    ("standard", "linux", False, False, False),
    ("standard", "win32", False, False, False),
    ("strict", "linux", False, False, False),
    ("standard", "darwin", True, False, True),
    ("standard", "darwin", False, False, False),
    ("standard", "linux", False, True, True),
    ("strict", "linux", False, True, True),
])
def test_sandbox_status_agrees_with_sandboxed(tmp_path, mode, platform, has_exec, has_bwrap, wrapped):
    from atlas.tools.shell_sandbox import sandboxed, status

    settings = _settings(tmp_path)
    settings.policy.shell_sandbox = mode
    st = status(settings, platform_name=platform, has_sandbox_exec=has_exec, has_bwrap=has_bwrap)
    assert st["wrapped"] is wrapped
    assert st["mode"] == mode
    argv = ["echo", "hi"]
    wrapped_argv, _label = sandboxed(list(argv), settings, platform_name=platform,
                                     has_sandbox_exec=has_exec, has_bwrap=has_bwrap)
    assert (wrapped_argv != argv) is wrapped
    if not wrapped:
        assert "programs run without a sandbox" in st["sentence"]
    else:
        assert "Programs run in a sandbox" in st["sentence"]


def test_sandbox_status_names_what_wraps(tmp_path):
    from atlas.tools.shell_sandbox import status

    settings = _settings(tmp_path)
    mac = status(settings, platform_name="darwin", has_sandbox_exec=True, has_bwrap=False)
    assert mac["wrapped"] and "macOS" in (mac["kind"] or "")
    linux = status(settings, platform_name="linux", has_sandbox_exec=False, has_bwrap=True)
    assert linux["wrapped"] and "bubblewrap" in (linux["kind"] or "").lower()


# Rule 3: grouping never hides an entry.
def test_groups_cover_every_path_exactly_once(tmp_path):
    from atlas.policy_view import policy_groups

    settings = _settings(tmp_path)
    settings.policy.deny_paths = [Path.home() / ".ssh2", tmp_path / "my_file.v2.txt"]
    groups = policy_groups(settings, home=tmp_path)
    for key, raw in (("allowed", settings.allowed_roots()),
                     ("denied", settings.deny_roots())):
        seen = [e["path"] for g in groups[key] for e in g["entries"]]
        assert sorted(seen) == sorted(str(p) for p in raw), key
        assert len(seen) == len(set(seen)), key
        for g in groups[key]:
            assert g["count"] == len(g["entries"])
    from atlas.safety.policy import protected_paths

    seen_p = [e["path"] for g in groups["protected"] for e in g["entries"]]
    assert sorted(seen_p) == sorted(str(p) for p in protected_paths(settings))


def test_user_added_paths_are_never_in_a_builtin_group(tmp_path):
    from atlas.policy_view import policy_groups

    settings = _settings(tmp_path)
    settings.policy.deny_paths = [tmp_path / ".ssh2"]
    groups = policy_groups(settings, home=tmp_path)
    for g in groups["denied"]:
        for e in g["entries"]:
            if e["path"].endswith(".ssh2"):
                assert g["title"] == "Places you added"


def test_paths_with_underscore_and_dot_survive(tmp_path):
    from atlas.policy_view import policy_groups, short_path

    settings = _settings(tmp_path)
    settings.policy.deny_paths = [tmp_path / "my_file.v2.txt"]
    groups = policy_groups(settings, home=tmp_path)
    paths = [e["path"] for g in groups["denied"] for e in g["entries"]]
    assert str(tmp_path / "my_file.v2.txt") in paths
    assert short_path(str(tmp_path / "my_file.v2.txt"), home=tmp_path) == "~/my_file.v2.txt"
    outside = "/etc/some_file.conf"
    assert short_path(outside, home=tmp_path) == outside


def test_protected_entries_have_plain_labels(tmp_path):
    from atlas.policy_view import policy_groups

    settings = _settings(tmp_path)
    groups = policy_groups(settings, home=tmp_path)
    entries = {Path(e["path"]).name: e for g in groups["protected"] for e in g["entries"]}
    assert "what Atlas remembers" in entries["MEMORY.md"]["label"]


def test_policy_feed_has_sandbox_and_groups(tmp_path):
    settings = _settings(tmp_path)
    _app, client = _client(settings)
    body = client.get("/api/policy").json()
    assert body["sandbox"]["mode"] == settings.policy.shell_sandbox
    assert "sentence" in body["sandbox"]
    assert body["groups"]["denied"] and body["groups"]["protected"]


# Rule 5 (feed half): the lifecycle payload carries warn_at.
def test_lifecycle_carries_warn_at(tmp_path):
    settings = _settings(tmp_path)
    settings.lifecycle.monthly_budget_usd = 50.0
    settings.lifecycle.budget_warn_at = 0.8
    _app, client = _client(settings)
    budget = client.get("/api/lifecycle").json()["budget"]
    assert budget["warn_at"] == pytest.approx(0.8)
    assert budget["budget_usd"] == 50.0
