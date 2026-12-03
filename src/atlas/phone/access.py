"""Phone access on/off: its record, the checks, and the undo.

This module's one job is whether the cockpit may be reached at this
computer's private name: turning it on (only when the cockpit stays on
this computer and the private network is installed, signed in and not
sharing anything to the internet), turning it off again (undoing only
what turning on did), and saying which state it is in. The record is a
small manifest in the state folder, read fresh on every check, so
turning off takes effect on the next request and a second process sees
it at once. Pairing uses one shared door record in the phone store
(open or closed, with a generation number): `off` closes it and wipes
all pairing state in one store transaction before the manifest, key
or serve entry move, and `on` opens it only after those are in place.
Whether access is on is read from the record and the door together:
a closed door reports off even when an interrupted `off` left the
record behind, and that `off` finishes on its next run.
`on`, `off` and the safety shut-off are serialised by a lock file in
the state folder (`phone.lock`), not the service instance lock.
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Callable

from contextlib import contextmanager

from ..providers.errors import redact_secrets
from . import tailnet

LOOPBACK_HOSTS = ("127.0.0.1", "::1", "localhost")
MANIFEST_NAME = "phone-manifest.json"
LOCK_NAME = "phone.lock"


def _phone_lock_path(settings) -> Path:
    """The lock file that serialises `on` and `off`, in the state folder."""
    return Path(settings.state_dir) / LOCK_NAME


@contextmanager
def _hold_phone_lock(settings):
    """Serialise phone `on`/`off` across processes (a lock file).

    It does: hold the state folder's `phone.lock` file lock (via
    `atlas._filelock.exclusive_lock`) for the whole call, so two
    `on`/`off` calls running at once cannot interleave — the later
    one runs only after the earlier one has finished, and cannot
    leave the door open with no manifest or remove an entry a
    later `on` added. This is a dedicated lock file in the state
    folder, not the background service's instance lock, so a phone
    command can run while the service holds its own lock.
    """
    from .._filelock import exclusive_lock

    Path(settings.state_dir).mkdir(parents=True, exist_ok=True)
    with exclusive_lock(_phone_lock_path(settings)):
        yield


class PhoneError(ValueError):
    """A plain-English reason a phone command was refused."""


def manifest_path(settings) -> Path:
    """The record of what turning phone access on set up.

    It does: name the one file inside the state folder. It must never:
    point outside the state folder.
    """
    return Path(settings.state_dir) / MANIFEST_NAME


def _read_manifest(settings) -> dict | None:
    try:
        data = json.loads(manifest_path(settings).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _door_is_closed(settings) -> bool:
    """True when the shared door record exists and is closed.

    Read read-only from the phone store; when there is no door
    record yet (a store made before it existed), the access record
    alone decides, as it did then.
    """
    try:
        from .devices import phone_db_path, stored_door_state

        state = stored_door_state(phone_db_path(settings))
    except Exception:  # noqa: BLE001 - the record alone decides then
        return False
    return state is not None and not state[0]


def is_phone_on(settings) -> bool:
    """Whether phone access is on, read fresh from its record.

    A record whose private name isn't a name at all counts as off,
    and so does a closed shared door: an `off` interrupted after
    its door wipe but before the record was removed still reports
    off, agreeing with the door. It must never: cache the answer —
    turning off, from any process, takes effect on the next request.
    """
    data = _read_manifest(settings)
    return bool(data and data.get("enabled") is True
                and tailnet.valid_private_name(data.get("private_name"))
                and not _door_is_closed(settings))


def private_name(settings) -> str | None:
    """This computer's private name while phone access is on, else None."""
    if not is_phone_on(settings):
        return None
    return tailnet.valid_private_name(_read_manifest(settings).get("private_name"))


def phone_address(settings) -> str | None:
    """The address a phone opens, `https://<private name>`, or None."""
    name = private_name(settings)
    return f"https://{name}" if name else None


def _is_loopback(host: str) -> bool:
    return host.strip().lower() in LOOPBACK_HOSTS


def _write_manifest(settings, record: dict) -> None:
    path = manifest_path(settings)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.writing")
    tmp.write_text(json.dumps(record, indent=1), encoding="utf-8")
    if os.name != "nt":  # owner-only on POSIX; other systems use their own rules
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
    os.replace(tmp, path)


def _unsafe_reason(status: tailnet.TailnetStatus, cockpit_port: int) -> str | None:
    if not status.installed:
        return ("the private network program (Tailscale) isn't installed on this "
                "computer. Install it, sign in, then run `atlas phone on` again.")
    if not status.signed_in:
        return ("the private network isn't signed in on this computer. Open "
                "Tailscale, sign in, then run `atlas phone on` again.")
    if not status.serve_known:
        return ("Atlas couldn't read what the private network is serving, so it "
                "won't turn phone access on until that can be checked.")
    if tailnet.has_funnel(status, cockpit_port):
        return ("the private network is sharing this computer to the internet "
                "(a funnel on port 443 or the cockpit's port). Turn that sharing "
                "off, then run `atlas phone on` again. Atlas never shares the "
                "cockpit to the internet.")
    return None


def turn_on(settings, *, runner=None, now_fn=None) -> list[str]:
    """Turn phone access on. Returns plain-English lines to show.

    It does: under the state folder's phone lock file, check the
    cockpit is on this computer, check the private network, ask it
    to serve HTTPS for the private name to the cockpit, record what
    it did, and only then open the shared door record — after the
    manifest and the serve entry are in place. It refuses: when
    `web.host` isn't on this computer (naming the setting), and when
    the network is missing, not signed in, unreadable or sharing to
    the internet, and when access is already on for a different
    cockpit port or private name (off first) — writing nothing and
    asking for no serve entry then. If opening the door fails after the serving entry was
    added, a record that was already there is restored untouched;
    on a first `on` the entry is rolled back, or the new record is
    kept as the ownership record so `off` can remove the entry.
    It must never: run an internet-sharing command, bind a
    listener, or show raw program output or any secret.
    """
    with _hold_phone_lock(settings):
        return _turn_on_locked(settings, runner=runner, now_fn=now_fn)


def _turn_on_locked(settings, *, runner=None, now_fn=None) -> list[str]:
    host = settings.web.host
    if not _is_loopback(host):
        raise PhoneError(
            f"Phone access needs the cockpit on this computer, but web.host is "
            f"set to \"{host}\". Set web.host to 127.0.0.1 in config.toml, then "
            "run `atlas phone on` again.")
    status = tailnet.get_status(runner=runner, cockpit_port=settings.web.port)
    reason = _unsafe_reason(status, settings.web.port)
    if reason is not None:
        raise PhoneError(f"Phone access isn't on: {reason}")
    assert status.dns_name is not None
    prior = _read_manifest(settings)
    if prior is not None and (prior.get("cockpit_port") != settings.web.port
                              or prior.get("private_name") != status.dns_name):
        # A repeat `on` for a different port or private name would point
        # the serving entry somewhere the record doesn't name, so a later
        # `off` couldn't remove it. Change nothing; off first, then on.
        raise PhoneError(
            "Phone access is already on for a different cockpit port or private "
            "name. Run `atlas phone off` first, then `atlas phone on`.")
    if not tailnet.add_serve_entry(runner=runner, cockpit_port=settings.web.port):
        raise PhoneError(
            "Phone access isn't on: the private network couldn't start serving "
            "this computer's name. Check Tailscale is running, then try again.")
    record = {
        "version": 1,
        "enabled": True,
        "private_name": status.dns_name,
        "cockpit_port": settings.web.port,
        "serve": {"https_port": 443, "target": f"http://127.0.0.1:{settings.web.port}"},
        "created_at": (now_fn or time.time)(),
    }
    _write_manifest(settings, record)
    # Open the shared door last: pairing may proceed only once the
    # manifest and the serve entry are both in place.
    try:
        from .devices import PhoneStore, phone_db_path

        PhoneStore(phone_db_path(settings)).open_door()
    except Exception as exc:  # noqa: BLE001 - leave no half-open door
        if prior is not None:
            # A record was already there and the door and the serving
            # entry still match it: put it back untouched, so `off`
            # can still undo what the earlier `on` set up.
            try:
                _write_manifest(settings, prior)
            except OSError:
                pass
        elif not tailnet.remove_serve_entry(
                runner=runner, cockpit_port=settings.web.port,
                private_name=status.dns_name):
            # First `on`, and the serving entry could not be rolled
            # back: keep the new record as the ownership record, so
            # `atlas phone off` can still remove the entry later.
            pass
        else:
            try:
                manifest_path(settings).unlink()
            except OSError:
                pass
        raise PhoneError(
            "Phone access isn't on: Atlas couldn't open the phone door. "
            "Try `atlas phone on` again.") from exc
    return [redact_secrets(line) for line in (
        "Phone access is on.",
        f"Your phones reach Atlas at https://{status.dns_name} (only devices "
        "signed in to your private network can open it).",
        "To add a phone: open Settings in the cockpit and choose Phone access, "
        "or run `atlas phone add`.",
        "Turn it off any time with `atlas phone off`.",
    )]


def _recorded_serve_port(manifest: dict | None) -> int | None:
    """The cockpit port of a complete, valid ownership record, else None.

    Turning off may remove a serve entry only when the record is the
    whole record turning on wrote: access on, a real private name, a
    port, and the HTTPS 443 entry serving exactly that port. A
    malformed or partial record proves nothing, so it removes nothing.
    """
    if not isinstance(manifest, dict) or manifest.get("enabled") is not True:
        return None
    if tailnet.valid_private_name(manifest.get("private_name")) is None:
        return None
    port = manifest.get("cockpit_port")
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        return None
    serve = manifest.get("serve")
    if not isinstance(serve, dict) or serve.get("https_port") != 443:
        return None
    if serve.get("target") != f"http://127.0.0.1:{port}":
        return None
    return port


def _recorded_private_name(manifest: dict | None) -> str | None:
    """The private name of a complete ownership record, else None."""
    if _recorded_serve_port(manifest) is None:
        return None
    assert isinstance(manifest, dict)
    return tailnet.valid_private_name(manifest.get("private_name"))


def _recorded_extra_files(manifest: dict | None) -> list[Path]:
    """Files outside Atlas's own records that turning off may remove: none.

    Security guard (rule 13): the manifest is a file a program could
    rewrite, so paths it names are never followed. Turning off removes
    only Atlas's own records (its manifest, its phone store) and the one
    serve entry it recorded. Switching this off — following the
    manifest's paths — makes the rule-13 test fail.
    """
    return []


def turn_off(settings, *, runner=None, now_fn=None) -> list[str]:
    """Turn phone access off and undo everything turning on set up.

    It does: under the state folder's phone lock file, first in one
    immediate store transaction close the shared door, bump its
    generation, and delete every pending code, guessing record,
    phone session, subscription and push record; only then remove
    only the serve entry Atlas recorded, then the manifest (the
    ownership record for that entry), then the push key, and list
    each step. When
    the serving entry's status cannot be checked, the entry is
    left as it was and the record is kept, so a later `off` still
    tries the removal. It works when the private network
    is gone, when the entry is already gone, and when run twice.
    It refuses: when the door wipe cannot commit — then it stops
    before the record, the key or the serving entry move, raises
    `PhoneError`, and the command exits non-zero.
    It must never: remove a file the record names outside Atlas's
    own records, or show a secret.
    """
    with _hold_phone_lock(settings):
        return _turn_off_locked(settings, runner=runner, now_fn=now_fn)


def _turn_off_locked(settings, *, runner=None, now_fn=None) -> list[str]:
    lines: list[str] = []
    manifest = _read_manifest(settings)
    recorded_port = _recorded_serve_port(manifest)
    # Only Atlas's own records are ever removed (rule 13 guard above).
    for _path in _recorded_extra_files(manifest):
        pass  # never reached: the guard returns no paths, on purpose
    # First, in ONE immediate transaction: close the shared door,
    # bump its generation, and delete every pending code, guessing
    # record, phone session, subscription and push record. Nothing
    # ended here can be remade behind the closed door: making a
    # code and redeeming one both check the door inside their own
    # immediate transaction. Only then do the manifest, the key and
    # the serve entry go.
    try:
        from .devices import PhoneStore, phone_db_path

        count = PhoneStore(phone_db_path(settings)).close_door_and_wipe()
    except Exception as exc:  # noqa: BLE001 - stop: nothing else may move
        raise PhoneError(
            "Atlas couldn't sign the phones out, so phone access is still "
            "on. Try again.") from exc
    lines.append("Closed the private door: the private name no longer reaches Atlas.")
    lines.append(f"Signed out {count} phone(s)." if count else "No phones were signed in.")
    lines.append("Deleted any pending pairing code.")
    # The serving entry next, while the record (the ownership record)
    # is still there to name it. When the entry's status cannot be
    # checked — the document is malformed where the entry would be,
    # or the status cannot be read — the record is kept, so running
    # `off` again still tries the removal.
    keep_record = False
    if manifest is not None and recorded_port is None:
        lines.append("The phone-access record wasn't complete, so Atlas left the "
                     "private network's serving entry as it was.")
    elif recorded_port is not None:
        outcome = tailnet.remove_serve_entry_checked(
            runner=runner, cockpit_port=recorded_port,
            private_name=_recorded_private_name(manifest))
        if outcome == "removed":
            lines.append("Removed the private network's serving entry for this computer.")
        elif outcome == "not_atlas":
            lines.append("Atlas left the private network's serving entry as it was: "
                         "it wasn't serving this cockpit at the recorded name, or "
                         "was already gone, so nothing was removed there.")
        else:
            keep_record = True
            lines.append("Atlas left the private network's serving entry as it was: "
                         "it wasn't serving this cockpit at the recorded name, or "
                         "was already gone, so nothing was removed there.")
            lines.append("Atlas couldn't check that entry, so it kept the "
                         "phone-access record: run `atlas phone off` again "
                         "to finish turning off.")
    # The record goes after the serving entry it names: it is the
    # ownership record, and whatever still needs it must be able to
    # finish on a later `off`.
    if keep_record:
        pass
    elif manifest is None:
        lines.append("Phone access was already off; nothing to undo.")
    else:
        try:
            manifest_path(settings).unlink()
            lines.append("Removed the phone-access record.")
        except FileNotFoundError:
            pass  # already gone; nothing to claim
        except OSError:
            lines.append("Couldn't remove the phone-access record; run "
                         "`atlas phone off` again to finish turning off.")
    try:
        from .push import delete_vapid_key

        delete_vapid_key(settings)
        lines.append("Removed the phone-notification key.")
    except Exception:  # noqa: BLE001 - no push module/key yet is fine
        pass
    return [redact_secrets(line) for line in lines]


def disable_if_unsafe(settings, *, runner=None) -> bool:
    """At service start: turn phone access off if the network turned unsafe.

    It does: under the phone lock file, when phone access is on and
    the private network is missing, signed out, unreadable or
    sharing to the internet, first in one immediate transaction
    close the door, bump its generation and wipe every code, guess
    record, session, subscription and push record; only then
    remove the manifest and the key, and say so in the log. It
    must never: run an internet-sharing command. True when it
    turned off.
    """
    with _hold_phone_lock(settings):
        return _disable_if_unsafe_locked(settings, runner=runner)


def _disable_if_unsafe_locked(settings, *, runner=None) -> bool:
    if not is_phone_on(settings):
        return False
    status = tailnet.get_status(runner=runner, cockpit_port=settings.web.port)
    name_changed = (status.dns_name is not None
                    and status.dns_name != private_name(settings))
    if _unsafe_reason(status, settings.web.port) is None and not name_changed:
        return False
    # First, the same one-transaction door wipe `off` does. If it
    # cannot commit, stop: keep the record and the key, and say the
    # phones could not be signed out.
    try:
        from .devices import PhoneStore, phone_db_path

        PhoneStore(phone_db_path(settings)).close_door_and_wipe()
    except Exception:  # noqa: BLE001 - stop: nothing else may move
        print("Atlas: couldn't sign the phones out, so phone access is "
              "still on. Run `atlas phone off` again.")
        return False
    try:
        manifest_path(settings).unlink()
    except OSError:
        pass
    try:
        from .push import delete_vapid_key

        delete_vapid_key(settings)
    except Exception:  # noqa: BLE001 - closing the door comes first
        pass
    print("Atlas: phone access turned off because the private network is no "
          "longer safe to use (missing, signed out, renamed, or sharing to "
          "the internet).")
    return True


def phone_status(settings, *, runner=None) -> str:
    """Phone access in plain English, with no secret and no raw output.

    It does: say on or off, the private address, and each phone's name
    with when it was added and last used. It must never: show a session
    id, a pairing code, a push key, the cockpit token, or raw private-
    network output.
    """
    if not is_phone_on(settings):
        if _read_manifest(settings) is not None and _door_is_closed(settings):
            return redact_secrets(
                "Phone access is off, but turning it off didn't finish. "
                "Run `atlas phone off` again to finish it.")
        return redact_secrets("Phone access is off. Turn it on with `atlas phone on`.")
    name = private_name(settings)
    lines = [f"Phone access is on. Phones reach Atlas at https://{name}."]
    try:
        from .devices import PhoneStore, format_when, phone_db_path

        phones = PhoneStore(phone_db_path(settings)).list_phones(now=time.time())
        if not phones:
            lines.append("No phones yet. Add one in Settings → Phone access, or with `atlas phone add`.")
        for phone in phones:
            lines.append(
                f"- {phone['name']}: added {format_when(phone['created_at'])}, "
                f"last used {format_when(phone['last_used'])}.")
    except Exception:  # noqa: BLE001 - status still answers without the store
        lines.append("No phones yet.")
    return redact_secrets("\n".join(lines))
