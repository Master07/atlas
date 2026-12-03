"""P5b browser tests at phone size (375px), through the private name.

NOT RUN in the builder's sandbox (no browser installed there); the lead
runs them in the gate. Requests reach the loopback test server with
their Host rewritten to the private name by request routing — the test
stand-in for `tailscale serve` — and writes get the HTTPS origin of
that name, as the real private network would give them.
"""
from __future__ import annotations

import json
import time

import pytest
from playwright.sync_api import expect

pytestmark = pytest.mark.browser

NAME = "phone-test.tailscale123.ts.net"


@pytest.fixture
def phone_page(page, cockpit):
    """A 375px page signed in as a phone, through the private name."""
    import os
    from pathlib import Path

    state = Path(cockpit.state_dir)
    (state / "phone-manifest.json").write_text(json.dumps(
        {"version": 1, "enabled": True, "private_name": NAME,
         "cockpit_port": cockpit.settings.web.port}), encoding="utf-8")
    from atlas.phone.devices import PhoneStore

    sid = PhoneStore(state / "phone.db").create_session("Browser phone", now=time.time())
    # bypass_csp only lets the test's own wait_for_function predicates run;
    # the page's policy is checked by the server tests.
    context = page.context.browser.new_context(viewport={"width": 375, "height": 700},
                                               bypass_csp=True)

    def rewrite(route):
        # The browser won't let a route change the Host header, so the test
        # fetches each request itself with the private name as Host (what
        # the private network does) and hands the answer back to the page.
        # The event stream never ends, so it isn't fetched here.
        if route.request.url.endswith("/api/events"):
            route.abort()
            return
        headers = dict(route.request.headers)
        headers["host"] = NAME
        if route.request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            headers["origin"] = f"https://{NAME}"
        route.fulfill(response=route.fetch(headers=headers))

    context.route("**/*", rewrite)
    context.add_cookies([{"name": "atlas_phone", "value": sid,
                          "url": cockpit.base, "httpOnly": True}])
    phone = context.new_page()
    yield phone
    context.unroute_all(behavior="ignoreErrors")
    context.close()


def test_pairing_page_at_phone_size(phone_page, cockpit):
    phone_page.goto(cockpit.base + "/#pair")
    expect(phone_page.get_by_role("heading", name="Add this phone")).to_be_visible()
    expect(phone_page.get_by_label("Phone name")).to_be_visible()
    expect(phone_page.get_by_label("Pairing code")).to_be_visible()


def test_waiting_and_tasks_at_phone_size(phone_page, cockpit):
    phone_page.goto(cockpit.base + "/#approvals")
    # At phone width the main menu folds behind its button.
    expect(phone_page.get_by_role("button", name="Open the menu")).to_be_visible()
    expect(phone_page.get_by_role("heading", name="Waiting for you")).to_be_visible()
    phone_page.goto(cockpit.base + "/#tasks")
    expect(phone_page.locator("body")).to_contain_text("Background tasks")


def test_tool_propose_says_review_on_computer(phone_page, cockpit):
    from atlas.approvals import Approval, Confirmation

    pending = Approval(id="prop9999", surface="web",
                       confirmation=Confirmation(tool="tool_propose", kind="tool_propose",
                                                 question="Save this tool?"))
    cockpit.app.state.broker._pending[pending.id] = pending
    phone_page.goto(cockpit.base + "/#approvals")
    expect(phone_page.locator(".review-on-computer")).to_contain_text("Review on your computer")


def test_signed_out_phone_sees_the_pairing_page(phone_page, cockpit):
    # The phone's session ends (signed out from the computer): at the
    # private name it must get the pairing page again, never the
    # computer's token box, which the private door refuses anyway.
    from pathlib import Path

    from atlas.phone.devices import PhoneStore

    PhoneStore(Path(cockpit.state_dir) / "phone.db").revoke_by_name("Browser phone")
    phone_page.goto(cockpit.base + "/#chat")
    expect(phone_page.get_by_text(
        "This phone is signed out. Add it again from your computer.")).to_be_visible()
    expect(phone_page.get_by_label("Login token")).to_have_count(0)
    expect(phone_page.get_by_label("Pairing code")).to_be_visible()


def test_worker_caches_only_the_shell(phone_page, cockpit):
    phone_page.goto(cockpit.base + "/#chat")
    phone_page.wait_for_function(
        "navigator.serviceWorker && navigator.serviceWorker.controller !== null",
        timeout=10000)
    cached = phone_page.evaluate(
        """async () => {
          const names = await caches.keys();
          const urls = [];
          for (const name of names) {
            const cache = await caches.open(name);
            for (const request of await cache.keys()) urls.push(new URL(request.url).pathname);
          }
          return urls;
        }""")
    assert cached, "the shell should be cached after using the cockpit"
    assert all(not path.startswith("/api/") for path in cached), cached
