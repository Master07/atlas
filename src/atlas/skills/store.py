"""On-disk skill storage: ``<workspace>/skills/<name>/SKILL.md``.

The store is the only writer of skill files: it writes straight to disk (never
through ``fs_write``) and keeps append-only version history as plain files
under ``<workspace>/skills/.history/<name>/v<N>.md``. Enabled/disabled state
lives in ``<state_dir>/skills.json`` so toggling never creates a version.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path

from .._filelock import exclusive_lock
from ..config import Settings
from ..platform.base import effective_platform
from .model import NAME_RE, Skill, SkillError, SkillNotFound, parse, render, validate

SKILL_FILENAME = "SKILL.md"
HISTORY_DIRNAME = ".history"
STATE_FILENAME = "skills.json"
_HISTORY_RE = re.compile(r"^v(\d+)\.md$")


@dataclass
class SkillSummary:
    name: str
    version: int | None  # None when the file on disk is malformed
    enabled: bool
    available: bool
    reason: str  # "" when available
    triggers: list[str]
    error: str | None = None  # set when the file on disk is malformed
    description: str = ""


class SkillStore:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    # --- paths -----------------------------------------------------------
    @property
    def skills_dir(self) -> Path:
        return Path(self.settings.workspace) / "skills"

    @property
    def history_dir(self) -> Path:
        return self.skills_dir / HISTORY_DIRNAME

    @property
    def state_path(self) -> Path:
        return Path(self.settings.state_dir) / STATE_FILENAME

    def skill_path(self, name: str) -> Path:
        if not isinstance(name, str) or not NAME_RE.match(name):
            raise SkillNotFound(f"no such skill: {name!r}")
        return self.skills_dir / name / SKILL_FILENAME

    def _history_path(self, name: str, version: int) -> Path:
        self.skill_path(name)  # validates the name shape (no ../ escapes)
        return self.history_dir / name / f"v{version}.md"

    # --- reads -----------------------------------------------------------
    def list_skills(self) -> list[SkillSummary]:
        """Every skill on disk, sorted by name; malformed files are reported, never fatal."""
        out: list[SkillSummary] = []
        skills_dir = self.skills_dir
        if not skills_dir.is_dir():
            return out
        try:
            entries = sorted(p for p in skills_dir.iterdir() if p.is_dir())
        except OSError:
            return out
        for entry in entries:
            if entry.name == HISTORY_DIRNAME or not NAME_RE.match(entry.name):
                continue
            path = entry / SKILL_FILENAME
            if not path.is_file():
                continue
            try:
                skill = parse(path.read_text(encoding="utf-8"))
            except (SkillError, OSError, UnicodeDecodeError) as exc:
                out.append(
                    SkillSummary(
                        name=entry.name,
                        version=None,
                        enabled=self.is_enabled(entry.name),
                        available=False,
                        reason=f"malformed SKILL.md: {exc}",
                        triggers=[],
                        error=str(exc),
                    )
                )
                continue
            if skill.name != entry.name:
                problem = (
                    f"name {skill.name!r} does not match its folder {entry.name!r}"
                )
                out.append(
                    SkillSummary(
                        name=entry.name,
                        version=None,
                        enabled=self.is_enabled(entry.name),
                        available=False,
                        reason=f"malformed SKILL.md: {problem}",
                        triggers=[],
                        error=problem,
                    )
                )
                continue
            out.append(self._summarize(skill))
        return out

    def _summarize(self, skill: Skill) -> SkillSummary:
        available, reason = self._availability(skill)
        return SkillSummary(
            name=skill.name,
            version=skill.version,
            enabled=self.is_enabled(skill.name),
            available=available,
            reason=reason,
            triggers=list(skill.triggers),
            description=skill.description,
        )

    def _availability(self, skill: Skill) -> tuple[bool, str]:
        if skill.platforms is None:
            return True, ""
        plat = effective_platform()
        if plat in skill.platforms:
            return True, ""
        return False, f"not available on {plat} (platforms: {', '.join(skill.platforms)})"

    def load(self, name: str) -> Skill:
        """Load and validate a skill; raises :class:`SkillNotFound` or :class:`SkillError`."""
        path = self.skill_path(name)
        try:
            text = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            raise SkillNotFound(f"no such skill: {name!r}") from None
        except (OSError, UnicodeDecodeError) as exc:
            raise SkillError(f"skill {name!r} cannot be read: {exc}") from exc
        skill = parse(text)
        if skill.name != name:
            raise SkillError(
                f"skill {name!r} file names a different skill: {skill.name!r}"
            )
        return skill

    def load_version(self, name: str, version: int) -> Skill:
        path = self._history_path(name, version)
        try:
            text = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            raise SkillNotFound(f"no v{version} of skill {name!r}") from None
        except (OSError, UnicodeDecodeError) as exc:
            raise SkillError(f"skill {name!r} v{version} cannot be read: {exc}") from exc
        return parse(text)

    def history(self, name: str) -> list[int]:
        """Saved version numbers, oldest first."""
        if not isinstance(name, str) or not NAME_RE.match(name):
            raise SkillNotFound(f"no such skill: {name!r}")
        folder = self.history_dir / name
        if not folder.is_dir():
            return []
        try:
            names = [p.name for p in folder.iterdir()]
        except OSError:
            return []
        versions = []
        for filename in names:
            match = _HISTORY_RE.match(filename)
            if match:
                versions.append(int(match.group(1)))
        return sorted(versions)

    def match_trigger(self, text: str) -> str | None:
        """The enabled, available skill whose trigger exactly equals ``text``.

        Comparison is case-insensitive on trimmed text. Save-time validation
        keeps triggers unique, so at most one skill can match.
        """
        want = text.strip().lower()
        if not want:
            return None
        for summary in self.list_skills():
            if not summary.enabled or not summary.available or summary.error:
                continue
            for trigger in summary.triggers:
                if trigger.strip().lower() == want:
                    return summary.name
        return None

    def next_version(self, name: str) -> int:
        """The version a save would assign (the current max plus one)."""
        return self._current_version(name) + 1

    def validate_for_save(self, skill: Skill) -> None:
        """Everything ``save`` checks before writing (so callers can pre-check)."""
        validate(skill)
        self._check_trigger_conflicts(skill)

    # --- writes ----------------------------------------------------------
    def save(self, skill: Skill) -> int:
        """Validate and save a skill, returning the new version number.

        The version is always assigned here: the value on the given skill is
        ignored. Every save also appends to the ``.history`` folder, so history
        is append-only and rollbacks are just new saves.
        """
        validate(skill)
        with exclusive_lock(self.skills_dir / ".lock"):
            # Re-checked under the lock: two concurrent saves must not both
            # pass and then claim the same trigger.
            self._check_trigger_conflicts(skill)
            previous = self._current_version(skill.name)
            version = previous + 1
            skill.version = version
            content = render(skill)
            skill_path = self.skill_path(skill.name)
            skill_path.parent.mkdir(parents=True, exist_ok=True)
            self._atomic_write(skill_path, content)
            history_path = self._history_path(skill.name, version)
            history_path.parent.mkdir(parents=True, exist_ok=True)
            self._atomic_write(history_path, content)
            return version

    def _current_version(self, name: str) -> int:
        candidates = self.history(name)
        path = self.skills_dir / name / SKILL_FILENAME
        if path.is_file():
            try:
                candidates.append(parse(path.read_text(encoding="utf-8")).version)
            except (SkillError, OSError, UnicodeDecodeError, ValueError):
                pass  # unparseable file: history alone decides the next version
        return max(candidates) if candidates else 0

    @staticmethod
    def _atomic_write(path: Path, content: str) -> None:
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(content, encoding="utf-8")
        os.replace(tmp, path)

    def _check_trigger_conflicts(self, skill: Skill) -> None:
        claimed = {t.strip().lower() for t in skill.triggers}
        claimed.discard("")
        if not claimed:
            return
        for summary in self.list_skills():
            if summary.name == skill.name or summary.error:
                continue
            for trigger in summary.triggers:
                if trigger.strip().lower() in claimed:
                    raise SkillError(
                        f"trigger {trigger!r} is already claimed by skill "
                        f"{summary.name!r}"
                    )

    def rollback(self, name: str, version: int) -> int:
        """Re-save an older version as a new version; history stays append-only."""
        old = self.load_version(name, version)
        if old.name != name:
            raise SkillError(f"skill {name!r} v{version} names {old.name!r}")
        return self.save(old)

    # --- enabled state (state dir, not frontmatter) ----------------------
    def _read_state(self) -> dict:
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError, OSError, UnicodeDecodeError):
            return {}
        return data if isinstance(data, dict) else {}

    def is_enabled(self, name: str) -> bool:
        """Skills are enabled once approved, so unknown names default to enabled."""
        with exclusive_lock(self.state_path.with_suffix(".lock")):
            disabled = self._read_state().get("disabled", {})
        if not isinstance(disabled, dict):
            return True
        return not disabled.get(name, False)

    def set_enabled(self, name: str, enabled: bool) -> None:
        self.skill_path(name)  # validates the name shape
        with exclusive_lock(self.state_path.with_suffix(".lock")):
            state = self._read_state()
            disabled = state.get("disabled", {})
            if not isinstance(disabled, dict):
                disabled = {}
            if enabled:
                disabled.pop(name, None)
            else:
                disabled[name] = True
            state["disabled"] = disabled
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.state_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
            os.replace(tmp, self.state_path)
