from __future__ import annotations

import io

from atlas import cli


def test_confirm_declines_without_a_tty(monkeypatch) -> None:
    # A piped/non-interactive stdin must not hang or abort — it declines instead.
    monkeypatch.setattr("sys.stdin", io.StringIO("y\n"))
    assert cli._confirm("allow this?") is False
