"""The private-network seam: Tailscale, behind one injectable runner.

This module's one job is everything Atlas asks the private network
(Tailscale) to do: is it installed, is it signed in, what is this
computer's private name, what is being served, is anything shared to the
internet (a funnel), and adding or removing the one serve entry Atlas
owns. Every call goes through one runner with a timeout, so tests use a
fake and never touch a real network program.

Assumptions (coded against documentation, not a real install — see the
package README): `tailscale status --json` reports `BackendState` and
`Self.DNSName`; `tailscale serve status --json` reports the serve
entries and any funnel sharing; `tailscale serve --bg --https=443
http://127.0.0.1:<port>` serves HTTPS 443 to the cockpit; `tailscale
serve --https=443 off` removes that entry.
"""
from __future__ import annotations

import json
import re
import subprocess
from dataclasses import dataclass
from typing import Callable

Runner = Callable[[list[str]], "tuple[int, str]"]

TIMEOUT_SECONDS = 10


def default_runner(argv: list[str]) -> tuple[int, str]:
    """The real runner: one `tailscale` call, output captured.

    It does: run `tailscale <argv>` with a timeout and return its exit
    code and combined output. It must never: run anything but the
    `tailscale` program.
    """
    try:
        done = subprocess.run(  # noqa: S603 - fixed program, list form
            ["tailscale", *argv], capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=TIMEOUT_SECONDS)
    except FileNotFoundError:
        return (127, "")
    except subprocess.TimeoutExpired:
        return (124, "")
    return (done.returncode, (done.stdout or "") + (done.stderr or ""))


@dataclass(frozen=True)
class TailnetStatus:
    """What Atlas knows about the private network, parsed safely.

    Anything unexpected is "not safe": `serve_known` is False when the
    serve status could not be read or parsed, and callers must refuse.
    """

    installed: bool
    signed_in: bool
    dns_name: str | None
    serve_known: bool
    funnel_ports: tuple[int, ...]


_NAME_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$")


def valid_private_name(value) -> str | None:
    """The private name in its usual spelling, or None when it isn't one.

    It does: lower-case the name and drop one trailing dot. It refuses:
    anything with a space, a slash, an underscore, a control character,
    an empty part or an over-long part — output like that is not a name
    the private network gave this computer. It must never: pass such a
    spelling on to a file, an address or the front door.
    """
    if not isinstance(value, str):
        return None
    name = value.strip().lower().rstrip(".")
    if not name or len(name) > 253:
        return None
    labels = name.split(".")
    if any(not label or len(label) > 63 or not _NAME_LABEL.match(label)
           for label in labels):
        return None
    return name


def _parse_json(text: str):
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return None
    return data if isinstance(data, dict) else None


def _funnel_ports(serve: dict, cockpit_port: int) -> tuple[int, ...]:
    """Ports shared to the internet in a serve-status document.

    Looks for funnel markers in the shapes the documentation shows:
    an `AllowFunnel` map naming a port, or a handler with funnel on.
    Unknown extra fields are ignored; a funnel anywhere on 443 or the
    cockpit's port is what callers refuse on.
    """
    found: set[int] = set()

    def walk(node, path=""):
        if isinstance(node, dict):
            for key, value in node.items():
                here = f"{path}/{key}"
                low = str(key).lower()
                if "funnel" in low and value:
                    for port in (443, cockpit_port):
                        if f":{port}" in here or f":{port}" in str(value):
                            found.add(port)
                walk(value, here)
        elif isinstance(node, list):
            for item in node:
                walk(item, path)

    walk(serve)
    # `AllowFunnel: {"host:443": true}` — the port lives in the key.
    allow = serve.get("AllowFunnel")
    if isinstance(allow, dict):
        for key, value in allow.items():
            if value:
                for port in (443, cockpit_port):
                    if str(key).endswith(f":{port}"):
                        found.add(port)
    return tuple(sorted(found))


def get_status(*, runner: Runner | None = None,
               cockpit_port: int = 8765) -> TailnetStatus:
    """Read the private network's state. Never raises for a bad network.

    It does: say whether the program is installed, signed in, this
    computer's private name (no trailing dot), whether the serve status
    was readable, and which of ports 443 / the cockpit's port are shared
    to the internet. It refuses: to trust output that is not the JSON
    shape it expects — that is reported as not signed in or not known.
    It must never: run a funnel command, or return raw program output.
    """
    run = runner or default_runner
    try:
        code, out = run(["status", "--json"])
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return TailnetStatus(False, False, None, False, ())
    if code == 127:
        return TailnetStatus(False, False, None, False, ())
    data = _parse_json(out) if code == 0 else None
    if data is None:
        # A program that answered oddly is present but not trusted.
        return TailnetStatus(code != 127, False, None, False, ())
    self_info = data.get("Self")
    dns = None
    if isinstance(self_info, dict):
        dns = valid_private_name(self_info.get("DNSName"))
    signed_in = data.get("BackendState") == "Running" and dns is not None
    try:
        scode, sout = run(["serve", "status", "--json"])
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return TailnetStatus(True, signed_in, dns, False, ())
    serve = _parse_json(sout) if scode == 0 else None
    if serve is None:
        return TailnetStatus(True, signed_in, dns, False, ())
    return TailnetStatus(True, signed_in, dns, True,
                         _funnel_ports(serve, cockpit_port))


def has_funnel(status: TailnetStatus, cockpit_port: int) -> bool:
    """True when port 443 or the cockpit's port is shared to the internet.

    It must never: say a network whose serve status is unknown is safe —
    callers check `serve_known` as well.
    """
    return 443 in status.funnel_ports or cockpit_port in status.funnel_ports


def add_serve_entry(*, runner: Runner | None = None,
                    cockpit_port: int) -> bool:
    """Ask the private network to serve HTTPS 443 to the cockpit.

    It does: run the one serve command Atlas owns, for this computer's
    private name on HTTPS 443 to `http://127.0.0.1:<cockpit_port>`.
    It must never: run a funnel command, serve plain HTTP to the
    internet, or target a non-loopback address. True when it worked.
    """
    run = runner or default_runner
    try:
        code, _ = run(["serve", "--bg", "--https=443",
                       f"http://127.0.0.1:{cockpit_port}"])
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return False
    return code == 0


def _serves_cockpit_port(serve: dict, cockpit_port: int,
                         private_name: str | None = None) -> bool:
    """True only when the recorded name's HTTPS 443 entry is Atlas's.

    It does: read the `Web` entry for `<private name>:443` (or, when
    no name is given, any `*:443` entry), take its root (`/`) handler,
    and compare that handler's whole proxy target with
    `http://127.0.0.1:<cockpit_port>`. The trailing-slash spelling
    `http://127.0.0.1:<cockpit_port>/` counts as the same target.
    It refuses: a 443 entry proxying another port, a longer port the
    recorded one is a prefix of (80 vs 8080), a target with an extra
    path, the cockpit port mentioned on any other handler or entry,
    and any entry for another private name.
    """
    web = serve.get("Web")
    if not isinstance(web, dict):
        return False
    expected = {f"http://127.0.0.1:{cockpit_port}",
                f"http://127.0.0.1:{cockpit_port}/"}
    if private_name is not None:
        name = valid_private_name(private_name)
        if name is None:
            return False
        wanted = f"{name}:443"
        entry = None
        for key, value in web.items():
            if isinstance(key, str) and key.lower() == wanted:
                entry = value
                break
        if not isinstance(entry, dict):
            return False
        entries = [entry]
    else:
        entries = [value for key, value in web.items()
                   if isinstance(key, str) and key.lower().endswith(":443")
                   and isinstance(value, dict)]
    for entry in entries:
        handlers = entry.get("Handlers")
        if not isinstance(handlers, dict):
            continue
        root = handlers.get("/")
        if not isinstance(root, dict):
            continue
        if root.get("Proxy") in expected:
            return True
    return False


def remove_serve_entry(*, runner: Runner | None = None,
                       cockpit_port: int,
                       private_name: str | None = None) -> bool:
    """Remove the HTTPS 443 serve entry, only if it is Atlas's own.

    It does: read the serve status first, and run the removal only
    when the HTTPS 443 handler for the recorded private name proxies
    to exactly `http://127.0.0.1:<port>` (or that target with one
    trailing slash). An entry serving anything else — another port,
    a longer port, an extra path, or the cockpit port only on some
    other handler — is not Atlas's to remove, so nothing is removed.
    It must never: run a funnel command, or remove an entry it could
    not check. True when it removed Atlas's entry; a missing program,
    an unreadable status or an entry that is not Atlas's is False,
    and callers carry on regardless.
    """
    run = runner or default_runner
    try:
        code, out = run(["serve", "status", "--json"])
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return False
    serve = _parse_json(out) if code == 0 else None
    if serve is None or not _serves_cockpit_port(
            serve, cockpit_port, private_name=private_name):
        return False
    try:
        code, _ = run(["serve", "--https=443", "off"])
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return False
    return code == 0
