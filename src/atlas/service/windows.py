"""Starting Atlas at login on Windows: one Task Scheduler task at logon.

This module's one job is the Windows login entry and its service
manager. The task runs as the user who installed it, with limited
rights, never as the system. Shared names, the record of what install
wrote, and the service-manager runner live in `atlas.service.common`;
the three public commands that choose between systems live in
`atlas.service.manage`.
"""
from __future__ import annotations

from pathlib import Path

from .common import (
    TASK_NAME,
    Runner,
    ServiceError,
    atomic_write,
    cockpit_address,
    log_path,
    refuse_control_characters,
    write_manifest,
)


def task_xml_path(settings) -> Path:
    """Where the task file install writes (and registers from) lives."""
    return Path(settings.state_dir) / "atlas-service-task.xml"


def build_task_xml(settings, *, executable: str, username: str) -> str:
    """The Task Scheduler file install registers.

    It does: escape every value for the file format, so a name or path
    with marks can never become a new field, a different user, or higher
    rights. It refuses: the program, workspace, or user name with a
    newline or control character. It must never: hold a secret, or ask
    for more than limited rights for the installing user.
    """
    from xml.sax.saxutils import escape as xml_escape

    refuse_control_characters(executable, "program path")
    refuse_control_characters(str(settings.workspace), "workspace folder")
    refuse_control_characters(username, "user name")
    user = xml_escape(username)
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">\n'
        "  <RegistrationInfo>\n"
        "    <Description>Atlas: starts at login and keeps running in the background.</Description>\n"
        "  </RegistrationInfo>\n"
        "  <Triggers>\n"
        "    <LogonTrigger>\n"
        "      <Enabled>true</Enabled>\n"
        f"      <UserId>{user}</UserId>\n"
        "    </LogonTrigger>\n"
        "  </Triggers>\n"
        "  <Principals>\n"
        '    <Principal id="Author">\n'
        f"      <UserId>{user}</UserId>\n"
        "      <LogonType>InteractiveToken</LogonType>\n"
        "      <RunLevel>LeastPrivilege</RunLevel>\n"
        "    </Principal>\n"
        "  </Principals>\n"
        "  <Settings>\n"
        "    <RestartOnFailure>\n"
        "      <Interval>PT5M</Interval>\n"
        "      <Count>3</Count>\n"
        "    </RestartOnFailure>\n"
        "  </Settings>\n"
        '  <Actions Context="Author">\n'
        "    <Exec>\n"
        f"      <Command>{xml_escape(executable)}</Command>\n"
        "      <Arguments>-m atlas service run</Arguments>\n"
        f"      <WorkingDirectory>{xml_escape(str(settings.workspace))}</WorkingDirectory>\n"
        "    </Exec>\n"
        "  </Actions>\n"
        "</Task>\n"
    )


def install_windows(settings, *, runner: Runner, home: Path, executable: str,
                    username: str | None, now_fn=None) -> list[str]:
    """Write and register the logon task. See `install_service` for the
    promises every system keeps; here the new task file is built before
    the old task is ended, so a refused file leaves it running. ``home``
    is accepted for the shared shape and not used: the task file lives
    in the state folder."""
    import getpass

    target = task_xml_path(settings)
    data = build_task_xml(
        settings, executable=executable,
        username=username or getpass.getuser()).encode("utf-8")
    # End the old task first: /Create /F replaces the entry but a running
    # task would keep the old program, so a repeat install must restart it.
    runner(["schtasks", "/End", "/TN", TASK_NAME])
    atomic_write(target, data)
    code, _out = runner(["schtasks", "/Create", "/XML", str(target), "/TN", TASK_NAME, "/F"])
    if code != 0:
        raise ServiceError("Windows couldn't set up Atlas to start at login. "
                           "Try `atlas service uninstall`, then install again.")
    code, _out = runner(["schtasks", "/Run", "/TN", TASK_NAME])
    if code != 0:
        raise ServiceError("Windows set up Atlas to start at login but couldn't start it now. "
                           "Try `atlas service uninstall`, then install again.")
    write_manifest(settings, platform_name="win32", files=[target],
                   executable=executable, now_fn=now_fn)
    return [
        f"Wrote {target} and registered the task",
        "Atlas will now start when you log in, and keep running in the background.",
        f"Open the cockpit at {cockpit_address(settings)} — the first time, it asks for the "
        "login token; get the login link any time with `atlas web --print-login`.",
        f"Log: {log_path(settings)}",
    ]


def status_windows(settings, *, runner: Runner) -> tuple[bool, str]:
    """Whether the task is installed, and whether it is running.

    The state field is read whole and compared exactly: "Not Running"
    contains "Running" but is not running. Never returns raw
    service-manager output.
    """
    installed = task_xml_path(settings).exists()
    if not installed:
        return False, "not running"
    code, out = runner(["schtasks", "/Query", "/TN", TASK_NAME])
    running = False
    if code == 0:
        import re

        for line in out.splitlines():
            match = re.search(r"(?i)\bstatus\b\s*[:=]\s*(.+)", line)
            if match:
                value = match.group(1).strip().split("  ")[0].strip().rstrip(",")
                running = value.lower() == "running"
    return True, "running" if running else "not running"
