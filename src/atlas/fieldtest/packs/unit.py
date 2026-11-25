"""Unit pack: run pytest in a subprocess, one result per test."""

from __future__ import annotations

import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path


def repo_root() -> Path:
    here = Path(__file__).resolve()
    for parent in (here.parent, *here.parents):
        if (parent / "pyproject.toml").exists():
            return parent
    return Path.cwd()


def run_pytest(include_browser: bool = False) -> list[dict]:
    """Run the suite with --junitxml and return one row per testcase."""
    import tempfile

    root = repo_root()
    with tempfile.NamedTemporaryFile(suffix=".xml", delete=False) as handle:
        junit_path = handle.name
    args = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
            f"--junitxml={junit_path}"]
    if include_browser:
        args.append("tests/")
    else:
        args.extend(["-m", "not browser", "tests/"])
    try:
        proc = subprocess.run(
            args,
            cwd=str(root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=600,
        )
    except subprocess.TimeoutExpired:
        return [{
            "case": "pytest-timeout",
            "verdict": "error",
            "reason": "pytest timed out after 600s",
            "ms": 600000.0,
        }]
    try:
        tree = ET.parse(junit_path)
    except (ET.ParseError, OSError) as exc:
        return [{
            "case": "pytest-junit",
            "verdict": "error",
            "reason": f"could not parse pytest junit xml: {exc}\n{proc.stdout[-2000:]}",
            "ms": 0.0,
        }]
    finally:
        try:
            Path(junit_path).unlink(missing_ok=True)
        except OSError:
            pass
    rows: list[dict] = []
    for testcase in tree.getroot().iter("testcase"):
        classname = testcase.get("classname", "")
        name = testcase.get("name", "")
        case_id = f"{classname}::{name}" if classname else name
        ms = float(testcase.get("time", "0") or 0) * 1000.0
        if testcase.find("failure") is not None:
            el = testcase.find("failure")
            rows.append({"case": case_id, "verdict": "fail",
                         "reason": (el.get("message", "") or "")[:2000], "ms": ms})
        elif testcase.find("error") is not None:
            el = testcase.find("error")
            rows.append({"case": case_id, "verdict": "error",
                         "reason": (el.get("message", "") or "")[:2000], "ms": ms})
        elif testcase.find("skipped") is not None:
            el = testcase.find("skipped")
            rows.append({"case": case_id, "verdict": "skip",
                         "reason": (el.get("message", "") or "")[:500], "ms": ms})
        else:
            rows.append({"case": case_id, "verdict": "pass", "reason": "", "ms": ms})
    if proc.returncode not in (0, 1, 5):
        rows.append({
            "case": "pytest-exit",
            "verdict": "error",
            "reason": f"pytest exited {proc.returncode}: {proc.stderr[-2000:]}",
            "ms": 0.0,
        })
    return rows
