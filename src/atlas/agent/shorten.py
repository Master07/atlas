"""Shorten old tool output in the request copy only (T1 rule 3). Stored messages never change."""
from __future__ import annotations


def shorten_messages(messages: list[dict], keep_full_turns: int, old_output_chars: int) -> list[dict]:
    if keep_full_turns == 0 or old_output_chars == 0:
        return [dict(m) for m in messages]
    user_idx = [i for i, m in enumerate(messages) if m.get("role") == "user"]
    if len(user_idx) <= keep_full_turns:
        return [dict(m) for m in messages]
    cutoff = user_idx[-keep_full_turns]
    limit_trigger = 2000
    out: list[dict] = []
    for i, m in enumerate(messages):
        copy = dict(m)
        if m.get("role") == "tool" and i < cutoff:
            content = m.get("content")
            # Only plain text is shortened, and only when cutting actually makes it shorter.
            if isinstance(content, str) and len(content) > max(limit_trigger, old_output_chars):
                n = len(content)
                short = (
                    content[:old_output_chars]
                    + f"\n[earlier output shortened to save space: {n} characters; run the tool again if you need it]"
                )
                if len(short) < n:
                    copy["content"] = short
        out.append(copy)
    return out
