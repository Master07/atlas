"""Where a background task may write (P5a).

A task gets a copy of Atlas's settings in which every folder Atlas may use is "ask" for writes, and the task's own
folders are "auto". The policy's most specific folder wins, so the user's own deeper folder rules still apply; the
deny list, protected files and the shell sandbox apply as always. Reads are unchanged.
"""
from __future__ import annotations

import os
from pathlib import Path

from ..config import Settings


def task_settings(settings: Settings, folders: list[str]) -> Settings:
    paths = dict(settings.policy.paths)
    for root in settings.allowed_roots():
        paths.setdefault(str(root), "ask")
        paths.setdefault(os.path.realpath(root), "ask")
    for folder in folders:
        paths[str(folder)] = "auto"
        paths[os.path.realpath(folder)] = "auto"
    policy = settings.policy.model_copy(update={"paths": paths})
    return settings.model_copy(update={"policy": policy})


def folders_for(settings: Settings, task) -> list[str]:
    """The task's own folder first, then the extra ones the user allowed."""
    from .store import own_folder

    own = str(own_folder(settings, task.id).resolve())
    return [own, *[f for f in task.folders if f != own]]


def home_dir(settings: Settings, task) -> Path:
    """Where a task's relative paths and commands start: its own folder."""
    from .store import own_folder

    return own_folder(settings, task.id)
