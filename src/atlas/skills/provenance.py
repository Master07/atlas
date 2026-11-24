"""Provenance gate: which tool outputs count as untrusted third-party text.

``skill_propose`` is denied when an untrusted-content tool ran since the last
user message unless that message explicitly asks to teach (contains
save/learn/teach/remember/skill). This stops a web page, a message, or a file
from teaching Atlas behind the user's back; the approval card stays the real
gate, this one just refuses to even ask on a tainted turn.

The rule fails closed: every tool is untrusted except the small explicit
:const:`TRUSTED_OUTPUT_TOOLS` list below — tools whose result is only Atlas's
own status text or the user's own approved content. A new tool (or a renamed
one) is therefore tainted from the day it registers, with no list to update.
"""

from __future__ import annotations

import re

#: Tools whose output is NOT third-party text, so a turn that ran only these
#: can still teach. Everything else — including ``shell_run`` (page text piped
#: through ``curl``), ``fs_search``/``fs_list`` (attacker-shaped file names),
#: the reminder/notes readers, and every ``web_*``/``browser_*``/``imessage_*``
#: tool — taints the turn. ``skill_use`` is trusted because its body is the
#: user's own approved skill text and its step outputs are already recorded
#: as separate tool runs. Keep this list small; if unsure, leave it untrusted.
TRUSTED_OUTPUT_TOOLS = frozenset(
    {
        "fs_delete",
        "fs_mkdir",
        "fs_move",
        "fs_write",
        "skill_forget",
        "skill_propose",
        "skill_use",
    }
)

TEACHING_WORDS = re.compile(r"\b(save|learn|teach|remember|skill)\b", re.IGNORECASE)


def user_message_allows_teaching(text: str | None) -> bool:
    """True when the user's message explicitly asks to teach a skill."""
    return bool(text) and bool(TEACHING_WORDS.search(text))
