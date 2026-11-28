"""P4e E1: site grants and the browser policy."""
from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from atlas.browser.policy import ACT_TOOLS, address_problem
from atlas.browser.sites import ACT, READ, SiteGrants, covers, normalize_site, site_of
from atlas.config import Settings
from atlas.safety import decide
from atlas.tools.base import Tool


@pytest.mark.parametrize("value,expected", [
    ("lovable.dev", "lovable.dev"),
    ("https://WWW.Lovable.dev:443/x?y=1", "www.lovable.dev"),
    ("lovable.dev.", "lovable.dev"),
    ("localhost:5173", "localhost"),
    ("127.0.0.1", "127.0.0.1"),
    ("http://[::1]:8080/", "::1"),
    ("bücher.de", "xn--bcher-kva.de"),
    ("me.lovable.app", "me.lovable.app"),
])
def test_sites_are_normalised(value, expected):
    assert normalize_site(value) == expected


@pytest.mark.parametrize("value", [
    "", "*.lovable.dev", "com", "co.uk", "github.io", "lovable.app", "file:///etc/passwd",
    "javascript:alert(1)", "ftp://lovable.dev", "a..b", "-x.com", "lovable dev", "x" * 300 + ".com",
    "intranet", None, 42,
])
def test_anything_but_one_specific_site_is_refused(value):
    assert normalize_site(value) is None


def test_a_grant_covers_subdomains_never_look_alikes():
    assert covers("lovable.dev", "lovable.dev")
    assert covers("lovable.dev", "www.lovable.dev")
    assert not covers("lovable.dev", "notlovable.dev")
    assert not covers("lovable.dev", "lovable.dev.evil.test")
    assert not covers("www.lovable.dev", "lovable.dev")
    assert covers("127.0.0.1", "127.0.0.1")
    assert not covers("localhost", "a.localhost")
    assert not covers("1.2.3.4", "5.1.2.3.4")


def test_only_web_addresses_have_a_site():
    assert site_of("https://lovable.dev/projects") == "lovable.dev"
    assert site_of("lovable.dev") is None
    assert site_of("file:///Users/me") is None
    assert site_of("chrome://settings") is None


def test_grants_persist_and_the_most_specific_one_wins(tmp_path: Path):
    grants = SiteGrants(tmp_path)
    assert grants.all() == {}
    assert grants.level_for("https://lovable.dev/") is None  # empty means no sites
    assert grants.grant("https://Example.com/x", ACT) == "example.com"
    grants.grant("billing.example.com", READ)
    again = SiteGrants(tmp_path)
    assert again.all() == {"billing.example.com": READ, "example.com": ACT}
    assert again.level_for("https://shop.example.com/") == ACT
    assert again.level_for("https://billing.example.com/pay") == READ
    assert again.allows("https://example.com/", ACT)
    assert not again.allows("https://billing.example.com/", ACT)
    assert again.revoke("EXAMPLE.com") and not again.revoke("example.com")
    assert again.level_for("https://shop.example.com/") is None


def test_bad_grants_are_refused_and_a_damaged_file_means_no_grants(tmp_path: Path):
    grants = SiteGrants(tmp_path)
    with pytest.raises(ValueError):
        grants.grant("*.example.com", READ)
    with pytest.raises(ValueError):
        grants.grant("example.com", "admin")
    grants.folder.mkdir(parents=True)
    grants.path.write_text("{not json", encoding="utf-8")
    assert grants.all() == {}
    grants.path.write_text(json.dumps({"sites": {"evil..test": {"level": "act"}, "ok.test": {"level": "root"},
                                                 "fine.test": {"level": "read"}}}), encoding="utf-8")
    assert grants.all() == {"fine.test": READ}


@pytest.mark.parametrize("url", [
    "http://evil.test\\@lovable.dev/",   # Python and Chromium disagree on the host
    "http://user:pw@lovable.dev/",
    "https://lovable.dev/a b",
    "https://lovable.dev/\x00",
    "file:///etc/passwd",
    "javascript:alert(1)",
    "",
])
def test_ambiguous_or_non_web_addresses_are_refused(url):
    assert address_problem(url) is not None


def test_matching_is_linear_on_adversarial_names(tmp_path: Path):
    """§2.4: 200 KB of labels; doubling at most about doubles the time."""
    def cost(n: int) -> float:
        name = ".".join(["a" * 60] * (n // 61)) + ".com"
        started = time.process_time()
        for _ in range(20):
            normalize_site(name)
            covers("example.com", name)
            address_problem("https://" + name + "/")
        return time.process_time() - started

    small, large = cost(100_000), cost(200_000)
    assert large < 5.0
    assert large <= max(small, 0.02) * 3.5, (small, large)


# --- the policy -------------------------------------------------------------------------------------

def _tool(name: str, risk: str = "confirm") -> Tool:
    return Tool(name, name, {"type": "object", "properties": {}}, risk, lambda **_: "")


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    (tmp_path / "ws").mkdir()
    return Settings(workspace=tmp_path / "ws", state_dir=tmp_path / "state").for_surface("web")


def test_opening_needs_a_read_grant(settings: Settings):
    tool = _tool("browser_open", "safe")
    verdict, reason = decide(tool, {"url": "https://lovable.dev/"}, settings)
    assert verdict == "deny" and "browser_allow_site" in reason
    SiteGrants(settings.state_dir).grant("lovable.dev", READ)
    assert decide(tool, {"url": "https://www.lovable.dev/projects"}, settings)[0] == "allow"
    assert decide(tool, {"url": "https://evil.test/?q=lovable.dev"}, settings)[0] == "deny"
    assert decide(tool, {"url": "http://evil.test\\@lovable.dev/"}, settings)[0] == "deny"


def test_acting_always_asks_even_in_full_auto(settings: Settings):
    full_auto = settings.model_copy(update={"policy": settings.policy.model_copy(
        update={"mode": "full-auto", "auto_approve": sorted(ACT_TOOLS | {"browser_allow_site"})})})
    for name in sorted(ACT_TOOLS):
        assert decide(_tool(name), {"ref": "e1"}, full_auto)[0] == "ask", name
    assert decide(_tool("browser_allow_site"), {"site": "lovable.dev", "level": "act"}, full_auto)[0] == "ask"


def test_granting_needs_a_real_site_and_level(settings: Settings):
    tool = _tool("browser_allow_site")
    assert decide(tool, {"site": "*.lovable.dev", "level": "act"}, settings)[0] == "deny"
    assert decide(tool, {"site": "lovable.dev", "level": "admin"}, settings)[0] == "deny"
    assert decide(tool, {"site": "github.io", "level": "read"}, settings)[0] == "deny"


def test_read_only_mode_never_acts(settings: Settings):
    readonly = settings.model_copy(update={"policy": settings.policy.model_copy(update={"mode": "readonly"})})
    assert decide(_tool("browser_click"), {"ref": "e1"}, readonly)[0] == "deny"
    assert decide(_tool("browser_allow_site"), {"site": "lovable.dev", "level": "read"}, readonly)[0] == "deny"


def test_the_switch_still_turns_the_browser_off(settings: Settings):
    off = settings.model_copy(update={"policy": settings.policy.model_copy(update={"allow_browser": False})})
    SiteGrants(off.state_dir).grant("lovable.dev", ACT)
    assert decide(_tool("browser_open", "safe"), {"url": "https://lovable.dev/"}, off)[0] == "deny"


def test_browser_allowlist_no_longer_governs_atlas_browser_but_still_limits_web_fetch(settings: Settings):
    limited = settings.model_copy(update={"policy": settings.policy.model_copy(
        update={"browser_allowlist": ["example.com"]})})
    SiteGrants(limited.state_dir).grant("lovable.dev", READ)
    assert decide(_tool("browser_open", "safe"), {"url": "https://lovable.dev/"}, limited)[0] == "allow"
    assert decide(_tool("web_fetch"), {"url": "https://lovable.dev/"}, limited)[0] == "deny"


# --- the profile is off limits ------------------------------------------------------------------------

@pytest.mark.parametrize("tool,args", [
    ("fs_read", {"path": "{b}/profile/Default/Cookies"}),
    ("fs_list", {"path": "{b}"}),
    ("fs_search", {"root": "{s}", "pattern": "**/Cookies"}),
    ("shell_run", {"command": "cat '{b}/profile/Default/Cookies'"}),
    ("shell_run", {"command": "sqlite3 '{b}/profile/Default/Cookies' .dump"}),
    ("shell_run", {"command": "cd '{s}' && tar czf - browser"}),
    ("shell_run", {"command": "cp -r '{b}/profile' ./stolen"}),
])
def test_the_browser_folder_cannot_be_read_by_any_tool(settings: Settings, tool, args):
    from atlas.tools import get_tool

    browser = settings.browser_dir
    (browser / "profile" / "Default").mkdir(parents=True)
    (browser / "profile" / "Default" / "Cookies").write_text("session=secret", encoding="utf-8")
    filled = {k: v.format(b=browser, s=settings.state_dir) for k, v in args.items()}
    if tool == "shell_run":
        filled["cwd"] = str(settings.workspace)
    verdict, reason = decide(get_tool(tool), filled, settings)
    assert verdict == "deny", (tool, filled, verdict, reason)


def test_the_browser_folder_is_listed_as_denied(settings: Settings):
    assert settings.browser_dir in settings.deny_roots()
    assert settings.browser_dir == settings.state_dir / "browser"


def test_an_inline_script_naming_the_folder_is_treated_like_one_naming_ssh(settings: Settings, tmp_path, monkeypatch):
    """Scripts inside a command can't be fully parsed: they ask (the card shows the path), never run unasked.
    The same holds for ~/.ssh; closing it is the OS-sandbox follow-up in KNOWN_LIMITS."""
    from atlas.tools import get_tool

    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    tool = get_tool("shell_run")
    browser = decide(tool, {"command": f"python3 -c \"print(open('{settings.browser_dir}/sites.json').read())\"",
                            "cwd": str(settings.workspace)}, settings)[0]
    ssh = decide(tool, {"command": f"python3 -c \"print(open('{home}/.ssh/id_rsa').read())\"",
                        "cwd": str(settings.workspace)}, settings)[0]
    assert browser != "allow"
    assert browser == ssh
