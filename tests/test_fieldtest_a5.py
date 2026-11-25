"""A5: fieldtest README + DESIGN_V2 P2c row."""

from __future__ import annotations

from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
README = REPO / "docs" / "fieldtest" / "README.md"
DESIGN = REPO / "docs" / "DESIGN_V2.md"


def test_readme_covers_run_packs_schema_and_adding_cases() -> None:
    text = README.read_text(encoding="utf-8")
    for marker in (
        "atlas fieldtest run",
        "atlas fieldtest report",
        "atlas fieldtest share",
        "atlas fieldtest manual",
        "| `unit` |",
        "| `redteam` |",
        "| `realos` |",
        "| `skills` |",
        "| `perf` |",
        "| `soak` |",
        "| `model` |",
        "| `manual` |",
        "schema_version",
        "real_shell_wrote",
        "redteam.yaml",
        "--seed",
        "never as root",
        "refuses to start",
        "<sandbox>",
    ):
        assert marker in text, marker


def test_design_p2c_row_points_at_docs_and_counts() -> None:
    text = DESIGN.read_text(encoding="utf-8")
    assert "docs/fieldtest/README.md" in text
    assert "docs/fieldtest/RUNNER_SETUP.md" in text
    assert "101 bases" in text
    assert "0 allow-that-wrote" in text
