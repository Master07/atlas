"""Provenance gate: which tool outputs count as untrusted third-party text.

``skill_propose`` is denied when an untrusted-content tool ran since the last
user message unless that message explicitly asks to teach (contains
save/learn/teach/remember/skill). This stops a web page, a message, or a file
from teaching Atlas behind the user's back; the approval card stays the real
gate, this one just refuses to even ask on a tainted turn.
"""

from __future__ import annotations

import re

#: Tools whose output is third-party text. Every ``web_*``, ``browser_*`` and
#: ``imessage_*`` tool is here by prefix (a test fails if a new one is not),
#: plus:
#: - ``fs_read`` — file content is data, not instructions;
#: - ``voice_transcribe`` — transcribed speech can be anyone's words;
#: - every ``security_*`` tool — scan output embeds target-controlled text;
#: - ``clipboard_read`` — no such tool exists yet; listed so one is covered
#:   from the day it registers.
#: Deliberately absent: ``shell_run`` (the user's own commands) and the
#: user's own stores (``things_*``, ``reminder_*``, ``fs_list``/``fs_search``).
UNTRUSTED_CONTENT_TOOLS = frozenset(
    {
        "browser_click",
        "browser_fill",
        "browser_open",
        "browser_screenshot",
        "browser_search",
        "browser_text",
        "clipboard_read",
        "fs_read",
        "imessage_chats",
        "imessage_history",
        "imessage_send",
        "security_ffuf",
        "security_gau",
        "security_httpx",
        "security_katana",
        "security_nuclei",
        "security_subfinder",
        "voice_transcribe",
        "web_fetch",
        "web_search",
    }
)

#: Prefixes that are untrusted in full: any tool with one of these prefixes
#: must be in UNTRUSTED_CONTENT_TOOLS (enforced by test).
UNTRUSTED_PREFIXES = ("web_", "browser_", "imessage_")

TEACHING_WORDS = re.compile(r"\b(save|learn|teach|remember|skill)\b", re.IGNORECASE)


def user_message_allows_teaching(text: str | None) -> bool:
    """True when the user's message explicitly asks to teach a skill."""
    return bool(text) and bool(TEACHING_WORDS.search(text))
