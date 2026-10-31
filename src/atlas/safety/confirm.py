from __future__ import annotations

from rich.prompt import Confirm


def confirm(question: str) -> bool:
    return Confirm.ask(question, default=False)
