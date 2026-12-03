"""Section 1: atlas.phone.tailnet (rules 2, 5). Fake runner only."""
from __future__ import annotations

import json

import pytest


def make_runner(status=None, serve=None, calls=None, fail_status=False):
    calls = calls if calls is not None else []

    def runner(argv):
        calls.append(list(argv))
        if argv[:2] == ["status", "--json"] or argv == ["status", "--json"]:
            if fail_status:
                raise FileNotFoundError("tailscale")
            return (0, json.dumps(status or {}))
        if argv[:2] == ["serve", "status"]:
            return (0, json.dumps(serve if serve is not None else {}))
        return (0, "")

    return runner, calls


GOOD_STATUS = {
    "BackendState": "Running",
    "Self": {"DNSName": "my-mac.tailscale123.ts.net.", "Online": True},
}


def test_installed_signed_in_and_name():
    from atlas.phone.tailnet import get_status

    runner, _ = make_runner(status=GOOD_STATUS, serve={"TCP": {"443": {"HTTPS": True}}})
    st = get_status(runner=runner, cockpit_port=8765)
    assert st.installed is True
    assert st.signed_in is True
    assert st.dns_name == "my-mac.tailscale123.ts.net"
    assert st.serve_known is True
    assert st.funnel_ports == ()


def test_missing_is_not_installed():
    from atlas.phone.tailnet import get_status

    runner, _ = make_runner(fail_status=True)
    st = get_status(runner=runner, cockpit_port=8765)
    assert st.installed is False
    assert st.signed_in is False


def test_not_signed_in():
    from atlas.phone.tailnet import get_status

    runner, _ = make_runner(status={"BackendState": "NeedsLogin", "Self": {"DNSName": "x.ts.net."}}, serve={})
    st = get_status(runner=runner, cockpit_port=8765)
    assert st.signed_in is False


def test_unexpected_output_is_not_safe():
    from atlas.phone.tailnet import get_status

    def runner(argv):
        if argv[0] == "status":
            return (0, "this is not json at all {{{")
        return (0, "{}")

    st = get_status(runner=runner, cockpit_port=8765)
    assert st.signed_in is False


def test_funnel_on_443_detected():
    from atlas.phone.tailnet import get_status, has_funnel

    serve = {"AllowFunnel": {"my-mac.tailscale123.ts.net:443": True}, "TCP": {"443": {"HTTPS": True}}}
    runner, _ = make_runner(status=GOOD_STATUS, serve=serve)
    st = get_status(runner=runner, cockpit_port=8765)
    assert 443 in st.funnel_ports
    assert has_funnel(st, 8765) is True


def test_funnel_on_cockpit_port_detected():
    from atlas.phone.tailnet import get_status, has_funnel

    serve = {"Web": {"x:8765": {"AllowFunnel": True}}}
    runner, _ = make_runner(status=GOOD_STATUS, serve=serve)
    st = get_status(runner=runner, cockpit_port=8765)
    assert has_funnel(st, 8765) is True


def test_unknown_serve_status_is_unsafe():
    from atlas.phone.tailnet import get_status

    def runner(argv):
        if argv[0] == "status":
            return (0, json.dumps(GOOD_STATUS))
        return (1, "")

    st = get_status(runner=runner, cockpit_port=8765)
    assert st.serve_known is False


def test_add_and_remove_serve_use_https_only_and_never_funnel():
    from atlas.phone.tailnet import add_serve_entry, remove_serve_entry

    calls: list = []

    def runner(argv):
        calls.append(list(argv))
        if argv[:2] == ["serve", "status"]:
            return (0, json.dumps({"Web": {"h:443": {"Handlers": {
                "/": {"Proxy": "http://127.0.0.1:8765"}}}}}))
        return (0, "")

    add_serve_entry(runner=runner, cockpit_port=8765)
    remove_serve_entry(runner=runner, cockpit_port=8765)
    flat = [" ".join(c) for c in calls]
    assert any("--https=443" in c and "http://127.0.0.1:8765" in c for c in flat)
    assert all("funnel" not in c for c in flat)
    # security guard: no plain-http serve, no 0.0.0.0 target
    assert all("0.0.0.0" not in c for c in flat)


# finding 2: removal uses its port - only an entry serving the cockpit
# port Atlas recorded may be removed
def test_remove_serve_only_when_the_entry_targets_that_port():
    from atlas.phone.tailnet import remove_serve_entry

    calls: list = []

    def runner(argv):
        calls.append(list(argv))
        if argv[:2] == ["serve", "status"]:
            return (0, json.dumps({"Web": {"h:443": {"Handlers": {
                "/": {"Proxy": "http://127.0.0.1:8765"}}}}}))
        return (0, "")

    assert remove_serve_entry(runner=runner, cockpit_port=9999) is False
    assert not any(c[:2] == ["serve", "--https=443"] for c in calls), calls
    assert remove_serve_entry(runner=runner, cockpit_port=8765) is True
    assert any(c[:2] == ["serve", "--https=443"] for c in calls), calls


def test_remove_serve_with_unreadable_status_removes_nothing():
    from atlas.phone.tailnet import remove_serve_entry

    def runner(argv):
        if argv[:2] == ["serve", "status"]:
            return (1, "")
        return (0, "")

    assert remove_serve_entry(runner=runner, cockpit_port=8765) is False


# fix round 2, finding 1: only the recorded private name's HTTPS 443
# root handler, proxying exactly the recorded target, is Atlas's entry
def _serve_runner(serve, calls):
    def runner(argv):
        calls.append(list(argv))
        if argv[:2] == ["serve", "status"]:
            return (0, json.dumps(serve))
        return (0, "")

    return runner


NAME = "my-mac.tailscale123.ts.net"


def test_remove_serve_443_other_port_8443_cockpit_port_removes_nothing():
    from atlas.phone.tailnet import remove_serve_entry

    calls: list = []
    serve = {"Web": {
        f"{NAME}:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:9999"}}},
        f"{NAME}:8443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:8765"}}}}}
    runner = _serve_runner(serve, calls)
    assert remove_serve_entry(runner=runner, cockpit_port=8765,
                              private_name=NAME) is False
    assert not any(c[:2] == ["serve", "--https=443"] for c in calls), calls


def test_remove_serve_port_prefix_80_vs_8080_removes_nothing():
    from atlas.phone.tailnet import remove_serve_entry

    calls: list = []
    serve = {"Web": {
        f"{NAME}:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:8080"}}}}}
    runner = _serve_runner(serve, calls)
    assert remove_serve_entry(runner=runner, cockpit_port=80,
                              private_name=NAME) is False
    assert not any(c[:2] == ["serve", "--https=443"] for c in calls), calls


def test_remove_serve_target_with_extra_path_removes_nothing():
    from atlas.phone.tailnet import remove_serve_entry

    calls: list = []
    serve = {"Web": {
        f"{NAME}:443": {"Handlers": {
            "/": {"Proxy": "http://127.0.0.1:8765/unrelated"}}}}}
    runner = _serve_runner(serve, calls)
    assert remove_serve_entry(runner=runner, cockpit_port=8765,
                              private_name=NAME) is False
    assert not any(c[:2] == ["serve", "--https=443"] for c in calls), calls


def test_remove_serve_mention_on_another_handler_removes_nothing():
    from atlas.phone.tailnet import remove_serve_entry

    calls: list = []
    # cockpit port only on a non-root handler; root serves another port
    serve = {"Web": {
        f"{NAME}:443": {"Handlers": {
            "/": {"Proxy": "http://127.0.0.1:3000"},
            "/other": {"Proxy": "http://127.0.0.1:8765"}}}}}
    runner = _serve_runner(serve, calls)
    assert remove_serve_entry(runner=runner, cockpit_port=8765,
                              private_name=NAME) is False
    assert not any(c[:2] == ["serve", "--https=443"] for c in calls), calls


def test_remove_serve_other_private_name_443_removes_nothing():
    from atlas.phone.tailnet import remove_serve_entry

    calls: list = []
    serve = {"Web": {
        f"{NAME}:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:3000"}}},
        "other-machine.tailscale123.ts.net:443": {"Handlers": {
            "/": {"Proxy": "http://127.0.0.1:8765"}}}}}
    runner = _serve_runner(serve, calls)
    assert remove_serve_entry(runner=runner, cockpit_port=8765,
                              private_name=NAME) is False
    assert not any(c[:2] == ["serve", "--https=443"] for c in calls), calls


def test_remove_serve_exact_target_and_trailing_slash_remove():
    from atlas.phone.tailnet import remove_serve_entry

    for proxy in ("http://127.0.0.1:8765", "http://127.0.0.1:8765/"):
        calls: list = []
        serve = {"Web": {
            f"{NAME}:443": {"Handlers": {"/": {"Proxy": proxy}}}}}
        runner = _serve_runner(serve, calls)
        assert remove_serve_entry(runner=runner, cockpit_port=8765,
                                  private_name=NAME) is True, proxy
        assert any(c[:2] == ["serve", "--https=443"] for c in calls), calls


# fix round 3, finding 3: a malformed serve status is "not Atlas's
# entry" — it never crashes and never triggers a removal
@pytest.mark.parametrize("serve", [
    {"Web": {f"{NAME}:443": {"Handlers": {"/": {"Proxy": {}}}}}},
    {"Web": {f"{NAME}:443": {"Handlers": {"/": {"Proxy": []}}}}},
    {"Web": {f"{NAME}:443": {"Handlers": {"/": {"Proxy": 8765}}}}},
    {"Web": []},
    {"Web": {f"{NAME}:443": []}},
    {"Web": {f"{NAME}:443": {"Handlers": []}}},
    {"Web": {f"{NAME}:443": {"Handlers": {"/": []}}}},
    {"Web": {f"{NAME}:443": {}}},
    {},
    {"TCP": {"443": {"HTTPS": True}}},
])
def test_remove_serve_malformed_status_removes_nothing(serve):
    from atlas.phone.tailnet import remove_serve_entry

    calls: list = []
    runner = _serve_runner(serve, calls)
    assert remove_serve_entry(runner=runner, cockpit_port=8765,
                              private_name=NAME) is False
    assert not any(c[:2] == ["serve", "--https=443"] for c in calls), calls


@pytest.mark.parametrize("dns", [
    "evil\nname.ts.net.", "a b.ts.net.", "../../evil", "bad_name.ts.net.",
    "-bad.ts.net.", "bad..ts.net.", "a" * 300 + ".ts.net.",
])
def test_odd_private_name_is_not_trusted(dns):
    from atlas.phone.tailnet import get_status

    runner, _ = make_runner(
        status={"BackendState": "Running", "Self": {"DNSName": dns}}, serve={})
    st = get_status(runner=runner, cockpit_port=8765)
    assert st.signed_in is False
    assert st.dns_name is None


def test_timeout_is_not_safe():
    from atlas.phone.tailnet import get_status
    import subprocess

    def runner(argv):
        raise subprocess.TimeoutExpired(cmd=argv, timeout=5)

    st = get_status(runner=runner, cockpit_port=8765)
    assert st.installed is False or st.signed_in is False
