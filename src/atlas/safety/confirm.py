from __future__ import annotations

from rich.prompt import Confirm
from rich.text import Text


def confirm(question: str) -> bool:
    return Confirm.ask(Text(question), default=False)
