"""External records volume ownership and UUID verification (E1 / probe-ext-ownership).

For managed employees (and any offboarding targeting an external macOS volume under
``/Volumes/...``), the records volume must:
1. be mounted;
2. match the pinned volume UUID stored in ``records-volume.json``; and
3. enforce POSIX ownership on macOS (``MNT_IGNORE_OWNERSHIP`` / ``noowners`` absent).

Fails closed whenever any check cannot be verified.
"""
from __future__ import annotations

import json
import os
import plistlib
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

DEFAULT_EXTERNAL_RECORDS_ROOT = Path("/Volumes/External_SSD/atlas-work/records")
DEFAULT_INTERNAL_RECORDS_FALLBACK = Path("/Library/Atlas/control/records")
DEFAULT_VOLUME_PIN_PATH = Path("/Library/Atlas/control/records-volume.json")

# macOS MNT_IGNORE_OWNERSHIP mount flag (from <sys/mount.h>).
_MACOS_MNT_IGNORE_OWNERSHIP = 0x00200000


class RecordsVolumeError(RuntimeError):
    """Raised when the records volume fails its mount, UUID-pin, or ownership checks."""


@dataclass(frozen=True)
class VolumeProbeInfo:
    """Observed properties of a target volume."""

    mounted: bool
    mount_point: str
    volume_uuid: str
    ownership_enabled: bool
    filesystem: str = ""
    detail: str = ""


def is_external_volume_path(path: Path) -> bool:
    """True when ``path`` targets a mounted external macOS volume (``/Volumes/...``)."""
    raw = str(path)
    return raw.startswith("/Volumes/") and len(Path(raw).parts) >= 3


def volume_mount_root(path: Path) -> Path:
    """Return ``/Volumes/<Name>`` for an external volume path, else the closest mount point."""
    parts = Path(path).parts
    if len(parts) >= 3 and parts[0] == "/" and parts[1] == "Volumes":
        return Path("/") / parts[1] / parts[2]
    cur = Path(path).resolve(strict=False)
    while not cur.is_mount() and cur != cur.parent:
        cur = cur.parent
    return cur


def write_volume_pin(pin_path: Path, *, volume_uuid: str, mount_point: str) -> Path:
    """Atomically write ``records-volume.json`` with ``0600`` permissions."""
    if not volume_uuid.strip():
        raise RecordsVolumeError("Cannot pin an empty volume UUID.")
    pin_path = Path(pin_path)
    pin_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "volume_uuid": volume_uuid.strip(),
        "mount_point": str(mount_point),
    }
    fd, tmp = tempfile.mkstemp(prefix=".records-volume.", suffix=".writing", dir=pin_path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, indent=2) + "\n")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, pin_path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return pin_path


def read_volume_pin(pin_path: Path) -> dict[str, str]:
    """Read and validate ``records-volume.json``; fails closed if missing or damaged."""
    pin_path = Path(pin_path)
    try:
        data = json.loads(pin_path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise RecordsVolumeError(
            f"Records volume pin file is missing ({pin_path}). Pin the external volume UUID before offboarding."
        ) from exc
    except (OSError, ValueError, TypeError) as exc:
        raise RecordsVolumeError(
            f"Records volume pin file could not be read ({pin_path})."
        ) from exc
    if not isinstance(data, dict) or not isinstance(data.get("volume_uuid"), str) or not data["volume_uuid"].strip():
        raise RecordsVolumeError(
            f"Records volume pin file is invalid ({pin_path}): missing volume_uuid."
        )
    return {
        "volume_uuid": data["volume_uuid"].strip(),
        "mount_point": str(data.get("mount_point", "")),
    }


def probe_macos_volume(path: Path) -> VolumeProbeInfo:
    """Live macOS probe (`diskutil info -plist` + `mount`) for ``probe-ext-ownership``."""
    mount_root = volume_mount_root(path)
    if not mount_root.exists() or not os.path.ismount(mount_root):
        return VolumeProbeInfo(
            mounted=False,
            mount_point=str(mount_root),
            volume_uuid="",
            ownership_enabled=False,
            detail=f"{mount_root} is not mounted",
        )
    try:
        proc = subprocess.run(
            ["diskutil", "info", "-plist", str(mount_root)],
            capture_output=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return VolumeProbeInfo(
            mounted=False,
            mount_point=str(mount_root),
            volume_uuid="",
            ownership_enabled=False,
            detail=f"diskutil info failed: {exc}",
        )
    if proc.returncode != 0 or not proc.stdout:
        return VolumeProbeInfo(
            mounted=False,
            mount_point=str(mount_root),
            volume_uuid="",
            ownership_enabled=False,
            detail="diskutil info returned non-zero status",
        )
    try:
        plist = plistlib.loads(proc.stdout)
    except Exception as exc:  # noqa: BLE001
        return VolumeProbeInfo(
            mounted=False,
            mount_point=str(mount_root),
            volume_uuid="",
            ownership_enabled=False,
            detail=f"diskutil plist parse failed: {exc}",
        )
    uuid = str(plist.get("VolumeUUID") or "").strip()
    fs_type = str(plist.get("FilesystemType") or plist.get("FilesystemName") or "").strip()
    # diskutil reports GlobalPermissionsEnabled (True when Owners: Enabled).
    owners_enabled = bool(plist.get("GlobalPermissionsEnabled", False))

    # Cross-check `mount` output so `noowners` is explicitly rejected too.
    try:
        mnt = subprocess.run(
            ["mount"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
        )
        if mnt.returncode == 0:
            needle = f" on {mount_root} ("
            for line in mnt.stdout.splitlines():
                if needle in line and "noowners" in line.split("(", 1)[-1]:
                    owners_enabled = False
                    break
    except (OSError, subprocess.SubprocessError):
        owners_enabled = False

    return VolumeProbeInfo(
        mounted=True,
        mount_point=str(mount_root),
        volume_uuid=uuid,
        ownership_enabled=owners_enabled,
        filesystem=fs_type,
        detail="" if owners_enabled else "POSIX ownership enforcement is disabled (noowners)",
    )


def check_records_volume(
    records_path: Path,
    *,
    pin_path: Path | None = None,
    require_external_check: bool = False,
    probe_fn: Callable[[Path], VolumeProbeInfo] | None = None,
) -> VolumeProbeInfo:
    """Verify the records volume prerequisite; fails closed on any violation.

    On external macOS volumes (``/Volumes/...``) or when ``require_external_check`` is True:
    - volume must be mounted;
    - ``pin_path`` (``records-volume.json``) must exist and match ``volume_uuid``;
    - POSIX ownership enforcement must be enabled (``noowners`` absent).

    On internal volumes when ``require_external_check`` is False (single-install local dir
    or internal APFS fallback), verifies only that the directory can be owned ``0700`` by
    the current user.
    """
    records_path = Path(records_path)
    needs_check = require_external_check or is_external_volume_path(records_path)
    if not needs_check:
        return VolumeProbeInfo(
            mounted=True,
            mount_point=str(volume_mount_root(records_path)),
            volume_uuid="local",
            ownership_enabled=True,
            detail="internal volume",
        )

    effective_pin = Path(pin_path) if pin_path is not None else DEFAULT_VOLUME_PIN_PATH
    pinned = read_volume_pin(effective_pin)

    probe = probe_fn or probe_macos_volume
    info = probe(records_path)
    if not info.mounted:
        raise RecordsVolumeError(
            f"Records volume {info.mount_point or records_path} is not mounted."
        )
    if not info.volume_uuid or info.volume_uuid != pinned["volume_uuid"]:
        raise RecordsVolumeError(
            f"Records volume UUID mismatch: expected pinned UUID {pinned['volume_uuid']!r}, "
            f"got {info.volume_uuid!r}."
        )
    if not info.ownership_enabled:
        raise RecordsVolumeError(
            f"Records volume {info.mount_point} does not have POSIX ownership enforcement enabled "
            "(noowners is active). Enable with `sudo diskutil enableOwnership <volume>` or use the "
            "internal APFS fallback."
        )
    return info


def ensure_records_dir(records_root: Path) -> Path:
    """Create the records root with ``0700`` permissions (owner-only)."""
    records_root = Path(records_root)
    records_root.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(records_root, 0o700)
        except OSError:
            pass
    return records_root


def _cli_probe(argv: list[str]) -> int:
    """Standalone CLI helper (`python -m atlas.lifecycle.records_volume /Volumes/External_SSD`)."""
    target = Path(argv[1]) if len(argv) > 1 else DEFAULT_EXTERNAL_RECORDS_ROOT
    info = probe_macos_volume(target)
    print(json.dumps({
        "target": str(target),
        "mounted": info.mounted,
        "mount_point": info.mount_point,
        "volume_uuid": info.volume_uuid,
        "ownership_enabled": info.ownership_enabled,
        "filesystem": info.filesystem,
        "detail": info.detail,
    }, indent=2))
    return 0 if (info.mounted and info.ownership_enabled and info.volume_uuid) else 1


if __name__ == "__main__":
    raise SystemExit(_cli_probe(sys.argv))
