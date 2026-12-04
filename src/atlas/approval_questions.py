"""Plain questions for every built-in tool that can ask.

Offers:
- :func:`question_for`: one plain question for a tool and its arguments.
- :func:`verbatim_values`: every argument value, unchanged, in the order given.

A question never contains the tool's internal name, a ``(``, or the words
"requires confirmation". A string value is copied into the question as sent
and is never rewritten. :func:`verbatim_values` never drops an argument and
never changes a string. This module does not decide, run a tool, or mask
secrets: the caller masks the finished question.
"""
from __future__ import annotations

import json
import re

_TOKEN = re.compile(r"\{([A-Za-z0-9_]+)\}")

# One sentence each. Tokens are argument names; they are replaced with the
# value, or with plain words when that value was not sent.
_TEMPLATES = {
    "browser_allow_site": "Allow Atlas to use {site}?",
    "browser_click": "Click this on the page?",
    "browser_screenshot": "Save a picture of the page to {path}?",
    "browser_select": "Choose this on the page?",
    "browser_type": "Type this into the page?",
    "fs_delete": "Move {path} to the Trash?",
    "fs_mkdir": "Make the folder {path}?",
    "fs_move": "Move {src} to {dst}?",
    "fs_write": "Save this text to {path}?",
    "imessage_chats": "Look at your Messages chats?",
    "imessage_history": "Read one Messages chat?",
    "imessage_send": "Send a Messages text to {to}?",
    "peekaboo_screenshot": "Take a screenshot and save it to {path}?",
    "privacy_settings_open": "Open the privacy settings pane?",
    "reminder_add": "Add a reminder called {title}?",
    "reminder_list": "Look at your reminders?",
    "screen_capture": "Take a screenshot of your screen and save it to {path}?",
    "security_ffuf": "Scan {url} for hidden paths?",
    "security_gau": "Look up old addresses for {domain}?",
    "security_httpx": "Check which addresses respond at {target}?",
    "security_katana": "Crawl {target} for links?",
    "security_nuclei": "Scan {target} for known problems?",
    "security_subfinder": "Look up names under {domain}?",
    "shell_run": "Run this program: {command} in {cwd}?",
    "skill_forget": "Forget the routine {name}?",
    "skill_propose": "Save the routine {name}?",
    "sonos_volume": "Change the volume on {name}?",
    "things_add": "Add a to-do called {title}?",
    "things_search": "Search your to-dos for {query}?",
    "tool_propose": "Save a new tool called {name}?",
    "voice_speak": "Say this aloud?",
    "voice_transcribe": "Turn the recording at {path} into text?",
    "web_fetch": "Load {url}?",
    "web_search": "Search the web for {query}?",
}


def _put(template: str, args: dict) -> str:
    def repl(match: re.Match) -> str:
        value = args.get(match.group(1))
        if isinstance(value, str) and value != "":
            return value
        return "the value below"
    return _TOKEN.sub(repl, template)


def question_for(name: str, args: dict | None = None) -> str:
    """The plain question for ``name``.

    A built-in tool that can ask and has no wording raises ``KeyError``.
    A tool Atlas did not ship still gets a plain question, so a check can ask
    about it. Never inserts the tool's internal name, and never rewrites a
    string it inserts. Must never say "requires confirmation" or wrap the
    question in parentheses.
    """
    args = args or {}
    template = _TEMPLATES.get(name)
    if template is None:
        from .tools.base import get_tool
        tool = get_tool(name)
        if tool is not None and tool.risk == "confirm":
            raise KeyError(name)
        shown = [value for value in args.values() if isinstance(value, str) and value]
        return "Atlas wants to do this." + (" " + " ".join(shown) if shown else "")
    return _put(template, args)


def verbatim_values(args: dict | None) -> list[tuple[str, str]]:
    """Each argument name with its value exactly as sent.

    Strings are copied. Other values are their JSON text. Never drops a key
    and never changes a string's characters.
    """
    out: list[tuple[str, str]] = []
    for key, value in (args or {}).items():
        if isinstance(value, str):
            shown = value
        elif value is None:
            shown = ""
        else:
            shown = json.dumps(value, ensure_ascii=False)
        out.append((str(key), shown))
    return out
