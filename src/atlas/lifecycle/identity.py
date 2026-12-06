"""Install identity, first-start timestamp, and candidate location discovery (L2a)."""
from __future__ import annotations

import json
import os
import secrets
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path

from .._filelock import exclusive_lock
from ..platform import current as current_platform

INSTALL_FILENAME = "install.json"


@dataclass(frozen=True)
class InstallIdentity:
    """Stable identifier and first-start timestamp for a single-install Atlas."""

    install_id: str
    first_started_at: float


def install_identity_path(settings) -> Path:
    return Path(settings.state_dir) / INSTALL_FILENAME


def read_install_identity(settings) -> InstallIdentity | None:
    """Read ``install.json`` without creating it; returns None if missing or unreadable."""
    p = install_identity_path(settings)
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return None
        install_id = data.get("install_id")
        first_started_at = data.get("first_started_at")
        if (
            isinstance(install_id, str)
            and install_id.strip()
            and isinstance(first_started_at, (int, float))
            and first_started_at > 0
        ):
            return InstallIdentity(install_id=install_id.strip(), first_started_at=float(first_started_at))
    except (OSError, ValueError, TypeError):
        pass
    return None


def ensure_install_identity(settings) -> InstallIdentity:
    """Return this install's identity, creating ``state/install.json`` once if absent."""
    existing = read_install_identity(settings)
    if existing is not None:
        return existing

    state_dir = Path(settings.state_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    with exclusive_lock(state_dir / ".install.lock"):
        existing = read_install_identity(settings)
        if existing is not None:
            return existing
        ident = InstallIdentity(
            install_id=f"inst-{secrets.token_hex(8)}",
            first_started_at=time.time(),
        )
        p = install_identity_path(settings)
        fd, tmp = tempfile.mkstemp(prefix=".install.", suffix=".writing", dir=state_dir)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(asdict(ident), indent=2) + "\n")
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
            os.replace(tmp, p)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        return ident


def candidate_config_and_state_locations(settings, *, cwd: Path | None = None) -> dict[str, list[str]]:
    """Every config, state, and legacy fallback location Atlas can read or fall back to."""
    plat = current_platform()
    home = Path.home()
    launch_dir = Path(cwd) if cwd is not None else Path.cwd()

    config_dirs: list[Path] = [plat.config_dir()]
    state_dirs: list[Path] = [Path(settings.state_dir), plat.state_dir()]
    extra_files: list[Path] = []
    legacy_dirs: list[Path] = []

    for d in plat.config_state_dirs():
        if d not in config_dirs and d not in state_dirs:
            legacy_dirs.append(d)

    # Platform-specific older fallback folders documented in L2_OFFBOARD_DESIGN.md
    if plat.name == "darwin":
        legacy_dirs.append(home / "Library" / "Application Support" / "atlas")
    elif plat.name == "win32":
        local = Path(os.environ.get("LOCALAPPDATA", str(home / "AppData" / "Local")))
        roaming = Path(os.environ.get("APPDATA", str(home / "AppData" / "Roaming")))
        legacy_dirs.extend([
            local / "atlas" / "atlas",
            roaming / "atlas",
            home / ".config" / "atlas",
            home / ".local" / "state" / "atlas",
        ])

    from ..config import _is_atlas_checkout, find_config_file, runtime_dotenv_files

    legacy_workspaces: list[Path] = []
    legacy_ws = home / "CommandCode" / "atlas" / "workspace"
    if (
        legacy_ws.exists()
        and not _is_atlas_checkout(legacy_ws.parent)
        and legacy_ws.resolve(strict=False) != Path(settings.workspace).resolve(strict=False)
    ):
        legacy_workspaces.append(legacy_ws)

    # Include verified Atlas config sources AND the dotenv files load_settings() actually loads.
    # Shared .env files outside Atlas's own config dirs live in `shared_env_files` so Step 6 strips
    # only Atlas keys rather than deleting an unrelated project's .env wholesale.
    found_cfg = find_config_file()
    if found_cfg is not None and found_cfg.exists():
        extra_files.append(found_cfg)
    # Also discover repo-local / workspace atlas.toml independently of runtime precedence
    # so wiping the preferred config never leaves a fallback config behind to reactivate.
    for fallback_cfg in (
        launch_dir / "atlas.toml",
        Path(settings.workspace) / "atlas.toml",
    ):
        if fallback_cfg.exists():
            extra_files.append(fallback_cfg)
    for cdir in config_dirs:
        cfg_env = cdir / ".env"
        if cfg_env.exists():
            extra_files.append(cfg_env)
    env_cfg = os.environ.get("ATLAS_CONFIG")
    if env_cfg:
        ec = Path(os.path.expanduser(env_cfg))
        if ec.exists():
            extra_files.append(ec)

    shared_env_files: list[Path] = []
    try:
        resolved_cdirs = {d.resolve(strict=False) for d in config_dirs}
        resolved_extras = {p.resolve(strict=False) for p in extra_files}
        for ep in runtime_dotenv_files():
            if ep.is_file() and ep.resolve(strict=False) not in resolved_extras:
                if ep.parent.resolve(strict=False) not in resolved_cdirs:
                    shared_env_files.append(ep)
    except Exception:  # noqa: BLE001
        pass

    def _dedup(paths: list[Path]) -> list[str]:
        """Preserve the final path component so symlinked legacy dirs stay links during wipe."""
        seen: list[str] = []
        for p in paths:
            expanded = Path(os.path.expanduser(str(p)))
            parent = expanded.parent.resolve(strict=False)
            s = str(parent / expanded.name) if expanded.name else str(expanded.resolve(strict=False))
            if s not in seen:
                seen.append(s)
        return seen

    return {
        "config_dirs": _dedup(config_dirs),
        "state_dirs": _dedup(state_dirs),
        "legacy_dirs": _dedup(legacy_dirs),
        "legacy_workspaces": _dedup(legacy_workspaces),
        "extra_files": _dedup(extra_files),
        "shared_env_files": _dedup(shared_env_files),
    }
