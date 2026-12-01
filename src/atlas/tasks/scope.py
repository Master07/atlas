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
    # The user's own "auto" folder rules are for chats they watch; in a task they become "ask" (deny stays deny),
    # so only the task's own folders are written without asking (Codex review, 2026-12-01).
    paths = {k: ("ask" if v == "auto" else v) for k, v in settings.policy.paths.items()}
    for root in settings.allowed_roots():
        paths.setdefault(str(root), "ask")
        paths.setdefault(os.path.realpath(root), "ask")
    for folder in folders:
        for key in (str(folder), os.path.realpath(folder)):
            if paths.get(key) != "deny":  # a folder you deny stays denied
                paths[key] = "auto"
    # Auto-approval of tools that can write is the user's choice for a chat they're watching, not for a task working
    # on its own: a shell command names no folder the policy can check, so auto-approving it would let a task write
    # anywhere. In a task those tools fall back to asking, except inside the task's own folders (found by the
    # security harness, 2026-12-01). Read-only tools keep their auto-approval.
    auto = [t for t in settings.policy.auto_approve if t not in WRITE_TOOLS]
    mode = "normal" if settings.policy.mode == "full-auto" else settings.policy.mode
    policy = settings.policy.model_copy(update={"paths": paths, "auto_approve": auto, "mode": mode})
    return settings.model_copy(update={"policy": policy})


#: Tools that can change files or run programs: never auto-approved inside a background task.
WRITE_TOOLS = frozenset({"shell_run", "fs_write", "fs_mkdir", "fs_move", "fs_delete"})


def folders_for(settings: Settings, task) -> list[str]:
    """The task's own folder first, then the extra ones the user allowed."""
    from .store import own_folder

    own = str(own_folder(settings, task.id).resolve())
    return [own, *[f for f in task.folders if f != own]]


def home_dir(settings: Settings, task) -> Path:
    """Where a task's relative paths and commands start: its own folder."""
    from .store import own_folder

    return own_folder(settings, task.id)
