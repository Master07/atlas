"""P4e E3: what Atlas must never type, and which actions need particular care (no browser needed)."""
from __future__ import annotations

import time

import pytest

from atlas.browser.review import ElementInfo, always_ask_reason, never_type_reason


def field(**kw) -> ElementInfo:
    return ElementInfo(tag=kw.pop("tag", "input"), **kw)


@pytest.mark.parametrize("info", [
    field(type="password"),
    field(type="password", name="username2", label="Username"),          # renamed, still a password
    field(autocomplete="current-password"),
    field(autocomplete="username new-password"),
    field(autocomplete="one-time-code", label="Code"),
    field(autocomplete="cc-number", label="Reference"),                  # labelled harmlessly
    field(autocomplete="cc-csc"),
    field(name="otp"), field(id="cvv2"), field(label="Card number"), field(placeholder="IBAN"),
    field(label="Account no"), field(label="Sort code"), field(name="ssn"), field(label="Aadhaar number"),
    field(label="PAN card"), field(label="UPI PIN"), field(label="IFSC"), field(label="Security code"),
    field(label="Verification code"), field(label="Passphrase"),
])
def test_atlas_never_types_credentials_codes_or_card_details(info):
    assert never_type_reason(info) is not None


@pytest.mark.parametrize("info", [
    field(label="Project name"), field(label="Search"), field(name="email", type="email"),
    field(label="Passenger name"), field(label="Pinned notes"), field(label="Company"), field(tag="textarea"),
])
def test_ordinary_fields_are_fine(info):
    assert never_type_reason(info) is None


@pytest.mark.parametrize("info,url,submit,expected", [
    (ElementInfo(tag="button", text="Pay now", is_submit=True), "https://supplier.test/bill", False, "pays"),
    (ElementInfo(tag="button", text="Continue"), "https://checkout.stripe.com/c/pay", False, "payment page"),
    (ElementInfo(tag="button", text="Next", form_action="https://supplier.test/payment/start"),
     "https://supplier.test/bill", False, "payment"),
    (ElementInfo(tag="a", text="Download PDF", download=True), "https://supplier.test/bill", False, "downloads"),
    (ElementInfo(tag="button", text="Delete account"), "https://supplier.test/settings", False, "deletes"),
    (ElementInfo(tag="button", text="Post"), "https://social.test/", False, "posts"),
    (ElementInfo(tag="button", text="Book"), "https://hotel.test/", False, "sends"),
    (ElementInfo(tag="button", text="Mark as read", is_submit=True), "https://supplier.test/", False, "form"),
    (ElementInfo(tag="input", label="Search"), "https://supplier.test/", True, "Enter"),
])
def test_consequential_actions_are_named_on_the_card(info, url, submit, expected):
    reason = always_ask_reason(info, url, submit=submit)
    assert reason is not None and expected in reason, reason


@pytest.mark.parametrize("info", [
    ElementInfo(tag="button", text="Create project"), ElementInfo(tag="a", text="Docs", href="https://x.test/docs"),
    ElementInfo(tag="button", text="Open menu"), ElementInfo(tag="input", label="Project name"),
])
def test_ordinary_actions_still_ask_but_need_no_warning(info):
    assert always_ask_reason(info, "https://lovable.dev/projects") is None


def test_the_card_describes_the_element_in_plain_words():
    assert ElementInfo(tag="button", text="Create project").title() == 'the button "Create project"'
    assert ElementInfo(tag="a", text="Docs").title() == 'the link "Docs"'
    assert ElementInfo(tag="input", label="Project name").title() == 'the field "Project name"'
    assert ElementInfo(tag="select", label="Plan").title() == 'the list "Plan"'
    assert ElementInfo(tag="div", role="button").title() == "an unnamed button"
    # Values are verbatim, underscores and all (§1.12).
    assert ElementInfo(tag="button", text="save_draft").title() == 'the button "save_draft"'


def test_the_fingerprint_ignores_position_but_not_identity():
    a = ElementInfo(tag="button", text="Pay now")
    assert a.fingerprint() == ElementInfo(tag="button", text="Pay now").fingerprint()
    assert a.fingerprint() != ElementInfo(tag="button", text="Delete account").fingerprint()


def test_classifiers_are_linear_on_adversarial_names():
    """§2.4: 200 KB names; doubling at most about doubles the time."""
    def cost(n: int) -> float:
        info = ElementInfo(tag="button", text="pass" * (n // 4), label="card " * (n // 5),
                           name="a-" * (n // 2), form_action="https://x.test/" + "pay/" * (n // 4))
        started = time.process_time()
        for _ in range(5):
            never_type_reason(info)
            always_ask_reason(info, "https://x.test/" + "a/" * (n // 2))
        return time.process_time() - started

    small, large = cost(100_000), cost(200_000)
    assert large < 5.0
    assert large <= max(small, 0.02) * 3.5, (small, large)
