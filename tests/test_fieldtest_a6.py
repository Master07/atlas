"""A6: manual pack data + `atlas fieldtest manual` recording."""

from __future__ import annotations

import json
from pathlib import Path

import yaml
from typer.testing import CliRunner

from atlas.cli import app as atlas_app

MANUAL_YAML = (
    Path(__file__).resolve().parent.parent / "src" / "atlas" / "fieldtest" / "data" / "manual.yaml"
)


def test_manual_yaml_has_six_guided_steps() -> None:
    with MANUAL_YAML.open("r", encoding="utf-8") as handle:
        steps = yaml.safe_load(handle)
    assert isinstance(steps, list) and len(steps) == 6
    ids = [s["id"] for s in steps]
    assert ids == [
        "voice-wake-trigger",
        "telegram-approval-phone",
        "web-cockpit-approve-deny",
        "teach-y-n-edit",
        "record-from-chat",
        "scheduled-job-live",
    ]
    for step in steps:
        assert step["instruction"].strip()
        assert step["check"].strip()


def test_manual_records_each_step_as_jsonl(tmp_path: Path) -> None:
    out = tmp_path / "manual-out"
    # pass, fail, skip, skip, skip, skip with a note on the first.
    answers = "\n".join([
        "pass", "worked first try",
        "fail", "",
        "skip", "",
        "skip", "",
        "skip", "",
        "skip", "",
    ]) + "\n"
    result = CliRunner().invoke(
        atlas_app, ["fieldtest", "manual", "--out", str(out), "--label", "t"], input=answers
    )
    assert result.exit_code == 0, result.output
    rows = [
        json.loads(line)
        for line in (out / "results.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert len(rows) == 6
    assert rows[0]["pack"] == "manual" and rows[0]["case"] == "voice-wake-trigger"
    assert rows[0]["verdict"] == "pass" and "worked first try" in rows[0]["reason"]
    assert rows[1]["verdict"] == "fail"
    assert all(r["schema_version"] == 1 for r in rows)
