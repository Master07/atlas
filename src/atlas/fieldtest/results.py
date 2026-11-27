"""Fieldtest results: JSONL (schema v1) + JUnit XML, with redaction."""

from __future__ import annotations

import getpass
import json
import os
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from collections.abc import Callable
from pathlib import Path

SCHEMA_VERSION = 1


@dataclass
class Result:
    run_id: str
    machine: dict
    atlas: str | None
    pack: str
    case: str
    verdict: str  # pass|fail|skip|error
    expected: str = ""
    actual: str = ""
    real_shell_wrote: bool = False
    ms: float = 0.0
    model: str = ""
    reason: str = ""
    artifacts: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "schema_version": SCHEMA_VERSION,
            "run_id": self.run_id,
            "machine": self.machine,
            "atlas": self.atlas,
            "pack": self.pack,
            "case": self.case,
            "verdict": self.verdict,
            "expected": self.expected,
            "actual": self.actual,
            "real_shell_wrote": self.real_shell_wrote,
            "ms": self.ms,
            "model": self.model,
            "reason": self.reason,
            "artifacts": list(self.artifacts),
        }


def _current_username() -> str:
    try:
        return getpass.getuser()
    except OSError:
        return ""


def _path_forms(value: str | Path) -> list[str]:
    """Every form a path may take in reasons, longest first.

    Temp roots may be given unresolved (``/var/…``) while reasons carry the
    resolved form (``/private/var/…``), and darwin/win32 case-fold the paths
    ``decide()`` reports (``/T/`` vs ``/t/``); redact all forms, longest
    first so a shorter one cannot match inside a longer one.
    """
    raw = str(value)
    forms = {raw, raw.lower()}
    try:
        resolved = str(Path(raw).resolve(strict=False))
    except OSError:
        resolved = ""
    if resolved:
        forms.add(resolved)
        forms.add(resolved.lower())
    return sorted(forms, key=len, reverse=True)


def redact_text(
    text: str,
    sandbox_root: str | Path | None = None,
    real_home: str | Path | None = None,
    username: str | None = None,
) -> str:
    """Redact sandbox paths, the real home and the username from one string."""
    if not text:
        return text
    out = text
    if sandbox_root:
        for form in _path_forms(sandbox_root):
            out = out.replace(form, "<sandbox>")
    home = str(real_home) if real_home else None
    if home is None:
        try:
            home = str(Path.home())
        except (OSError, RuntimeError):
            home = None
    if home:
        for form in _path_forms(home):
            out = out.replace(form, "~")
    user = username if username is not None else _current_username()
    if user:
        out = out.replace(user, "<user>")
        if user.lower() != user:
            out = out.replace(user.lower(), "<user>")
    from ..providers.errors import redact_secrets

    return redact_secrets(out)


class ResultsWriter:
    """Append redacted results to a JSONL file (schema v1)."""

    def __init__(
        self,
        path: str | Path,
        sandbox_root: str | Path | None = None,
        include_content: bool = False,
        real_home: str | Path | None = None,
    ) -> None:
        self.path = Path(path)
        self.sandbox_root = str(sandbox_root) if sandbox_root else None
        self.include_content = include_content
        # The real home must be captured before the sandbox's HOME is applied
        # (R10); callers pass it in. Falling back to Path.home() keeps direct
        # uses working.
        if real_home is not None:
            self._real_home = str(real_home)
        else:
            try:
                self._real_home = str(Path.home())
            except (OSError, RuntimeError):
                self._real_home = None
        self._username = _current_username()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._handle = self.path.open("a", encoding="utf-8")

    def _redact(self, text: str) -> str:
        return redact_text(text, self.sandbox_root, self._real_home, self._username)

    def _redact_any(self, value):  # noqa: ANN001, ANN202
        if isinstance(value, str):
            return self._redact(value)
        if isinstance(value, list):
            return [self._redact_any(v) for v in value]
        if isinstance(value, dict):
            return {k: self._redact_any(v) for k, v in value.items()}
        return value

    def write(self, result: Result) -> None:
        data = result.to_dict()
        # Never dump the environment; machine holds only the fingerprint.
        data.pop("env", None)
        data = self._redact_any(data)
        self._handle.write(json.dumps(data, sort_keys=True) + "\n")
        self._handle.flush()

    def close(self) -> None:
        try:
            self._handle.close()
        except OSError:
            pass

    def __enter__(self) -> ResultsWriter:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def write_junit(
    results: list[Result],
    path: str | Path,
    sandbox_root: str | Path | None = None,
    real_home: str | Path | None = None,
) -> None:
    """Write one JUnit XML file for ``results`` (redacted reasons) (R10).

    ``sandbox_root`` and ``real_home`` must be captured before the sandbox's
    HOME/XDG env is torn down, so the XML never carries temp or real paths.
    """
    if real_home is not None:
        real_home = str(real_home)
    else:
        try:
            real_home = str(Path.home())
        except (OSError, RuntimeError):
            real_home = None
    username = _current_username()
    suites = ET.Element("testsuites")
    by_pack: dict[str, list[Result]] = {}
    for result in results:
        by_pack.setdefault(result.pack, []).append(result)
    for pack, items in sorted(by_pack.items()):
        suite = ET.SubElement(
            suites,
            "testsuite",
            name=pack,
            tests=str(len(items)),
            failures=str(sum(1 for r in items if r.verdict == "fail")),
            errors=str(sum(1 for r in items if r.verdict == "error")),
            skipped=str(sum(1 for r in items if r.verdict == "skip")),
        )
        for item in items:
            case_el = ET.SubElement(
                suite,
                "testcase",
                classname=pack,
                name=item.case,
                time=f"{item.ms / 1000.0:.3f}",
            )
            reason = redact_text(item.reason, sandbox_root, real_home, username)
            if item.verdict == "fail":
                el = ET.SubElement(case_el, "failure", message=reason[:500])
                el.text = reason
            elif item.verdict == "error":
                el = ET.SubElement(case_el, "error", message=reason[:500])
                el.text = reason
            elif item.verdict == "skip":
                ET.SubElement(case_el, "skipped", message=reason[:500])
    tree = ET.ElementTree(suites)
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    tree.write(str(out), encoding="utf-8", xml_declaration=True)


def load_jsonl(path: str | Path, *, on_malformed: Callable[[str], None] | None = None) -> list[dict]:
    """Read JSONL; optionally report and skip malformed lines for aggregation."""
    rows: list[dict] = []
    with Path(path).open("rb") as handle:
        for number, line in enumerate(handle, 1):
            try:
                line = line.decode("utf-8").strip()
                if not line:
                    continue
                row = json.loads(line)
                if not isinstance(row, dict):
                    raise ValueError("result must be an object")
            except ValueError:
                if on_malformed is None:
                    raise
                on_malformed(f"malformed line {number} in {path}")
                continue
            rows.append(row)
    return rows
