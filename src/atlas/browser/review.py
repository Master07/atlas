"""What an action in Atlas's browser would touch, and what it must never do.

Pure functions over an element's description (gathered from the page's DOM by the engine), so
they are testable without a browser. The accessibility snapshot calls a password field a plain
"textbox", which is why these rules read the DOM: ``type``, ``autocomplete``, and the name, id,
label and placeholder.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .sites import site_of

#: ``autocomplete`` tokens for values Atlas never types (credentials, codes, card details).
NEVER_TYPE_AUTOCOMPLETE = frozenset({
    "current-password", "new-password", "one-time-code", "cc-number", "cc-csc", "cc-exp", "cc-exp-month",
    "cc-exp-year", "cc-type",
})
# Words in a field's name, id, label or placeholder that mean "never type this". No nested
# quantifiers: linear on any input (§2.4).
NEVER_TYPE_WORDS = re.compile(
    r"pass(?:word|wd|code|phrase)|\bpin\b|\botp\b|one[\s_-]?time|verification[\s_-]?code|\b2fa\b|\bmfa\b"
    r"|security[\s_-]?code|\bcvv\d?\b|\bcvc\b|\bcsc\b|card[\s_-]?(?:number|no\b)|\bcc[\s_-]?num|\biban\b"
    r"|account[\s_-]?(?:number|no\b)|\brouting\b|sort[\s_-]?code|\bssn\b|social[\s_-]?security"
    r"|aadhaa?r|\bpan[\s_-]?(?:number|card|no\b)|upi[\s_-]?pin|\bifsc\b|\bswift\b|\bbic\b",
    re.IGNORECASE,
)
# Buttons and links that send, pay, post or delete: they always ask, with a reason on the card.
CONSEQUENTIAL_WORDS = re.compile(
    r"\b(?:send|submit|pay|payment|buy|purchase|order|checkout|check[\s-]?out|book|reserve|post|publish"
    r"|tweet|share|delete|remove|erase|destroy|transfer|donate|subscribe|unsubscribe|confirm|place[\s-]order"
    r"|sign[\s-]?up|register|invite|approve|accept|deploy|cancel)\b",
    re.IGNORECASE,
)
PAYMENT_HOSTS = frozenset({
    "stripe.com", "paypal.com", "razorpay.com", "paytm.com", "payu.in", "phonepe.com", "adyen.com",
    "braintreegateway.com", "squareup.com", "klarna.com", "checkout.com", "wise.com", "revolut.com",
    "billdesk.com", "ccavenue.com", "cashfree.com", "instamojo.com", "pay.google.com",
})
PAYMENT_PATH = re.compile(r"/(?:checkout|payments?|pay|billing/pay)(?:[/?#.]|$)", re.IGNORECASE)
_TEXT_LIMIT = 300


def _clip(value: object, limit: int = _TEXT_LIMIT) -> str:
    text = " ".join(str(value or "").split())
    return text[:limit]


@dataclass
class ElementInfo:
    """What the engine learned about one element (never its current value)."""
    tag: str = ""
    type: str = ""
    role: str = ""
    label: str = ""
    text: str = ""
    name: str = ""
    id: str = ""
    placeholder: str = ""
    autocomplete: str = ""
    href: str = ""
    download: bool = False
    form_action: str = ""
    is_submit: bool = False
    editable: bool = False
    options: list[str] = field(default_factory=list)

    @classmethod
    def from_page(cls, data: dict) -> "ElementInfo":
        return cls(tag=_clip(data.get("tag"), 20).lower(), type=_clip(data.get("type"), 30).lower(),
                   role=_clip(data.get("role"), 40).lower(), label=_clip(data.get("label")),
                   text=_clip(data.get("text")), name=_clip(data.get("name")), id=_clip(data.get("id")),
                   placeholder=_clip(data.get("placeholder")), autocomplete=_clip(data.get("autocomplete")).lower(),
                   href=_clip(data.get("href"), 2000), download=bool(data.get("download")),
                   form_action=_clip(data.get("formAction"), 2000), is_submit=bool(data.get("isSubmit")),
                   editable=bool(data.get("editable")),
                   options=[_clip(o, 120) for o in (data.get("options") or [])][:200])

    def fingerprint(self) -> tuple:
        """What must still match when Atlas acts, after you approved."""
        return (self.tag, self.type, self.role, self.label, self.text[:120], self.name, self.id)

    def kind_word(self) -> str:
        if self.tag == "a" or self.role == "link":
            return "link"
        if self.tag == "select" or self.role in ("combobox", "listbox"):
            return "list"
        if self.tag == "button" or self.role == "button" or self.type in ("submit", "button", "reset", "image"):
            return "button"
        if self.tag in ("input", "textarea") or self.editable or self.role in ("textbox", "searchbox"):
            return "field"
        if self.role in ("checkbox", "radio", "switch", "tab", "menuitem", "option"):
            return self.role
        return "element"

    def title(self) -> str:
        """A plain description: the button "Create project"."""
        words = self.label or self.text or self.placeholder or self.name or self.id
        return f'the {self.kind_word()} "{words}"' if words else f"an unnamed {self.kind_word()}"


def never_type_reason(info: ElementInfo) -> str | None:
    """Why Atlas must not type into this field, or None. Atlas then asks you to type it yourself."""
    tokens = set(info.autocomplete.split())
    if info.type == "password":
        return "This is a password field."
    if tokens & {"current-password", "new-password"}:
        return "This field is for a password."
    if "one-time-code" in tokens:
        return "This field is for a one-time code."
    if tokens & NEVER_TYPE_AUTOCOMPLETE:
        return "This field is for card details."
    for text in (info.name, info.id, info.label, info.placeholder):
        if text and NEVER_TYPE_WORDS.search(text):
            return "This field looks like it's for a password, a code, or card or bank details."
    return None


def _host_is_payment(url: str) -> bool:
    site = site_of(url) if url else None
    return bool(site) and any(site == host or site.endswith("." + host) for host in PAYMENT_HOSTS)


def always_ask_reason(info: ElementInfo, page_url: str, *, submit: bool = False) -> str | None:
    """Why this action needs particular care on the card, or None. Every action asks; these are named."""
    if _host_is_payment(page_url) or _host_is_payment(info.form_action) or _host_is_payment(info.href):
        return "This is on a payment page."
    for url in (page_url, info.form_action, info.href):
        if url and PAYMENT_PATH.search(urlsplit(url).path or ""):
            return "This looks like a payment."
    if info.download:
        return "This downloads a file."
    if submit:
        return "This sends what's typed (it presses Enter)."
    words = " ".join((info.label, info.text, info.name, info.id))
    if CONSEQUENTIAL_WORDS.search(words):
        return "This looks like it sends, pays, posts or deletes something."
    if info.is_submit:
        return "This sends a form."
    return None
