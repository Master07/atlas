"""Secret lookup: OS keyring first, ``.env``/environment as a fallback (DESIGN_V2 §1.5).

Values are never logged or echoed — only names and their *source* are ever shown.
"""

from __future__ import annotations

import os

SERVICE = "atlas"


def _keyring():
    try:
        import keyring

        return keyring
    except Exception:  # noqa: BLE001 - keyring is optional at runtime
        return None


def _remember(value: str | None) -> None:
    """K1.1: every secret Atlas actually resolves is remembered so the
    sanitizer can redact its exact value wherever it later shows up,
    regardless of the shape it has. Lazy import avoids a circular import
    (``providers`` imports this module)."""
    if not value:
        return
    try:
        from .providers.errors import register_secret

        register_secret(value)
    except Exception:  # noqa: BLE001 - never let this break a secret lookup
        pass


def get_secret(name: str | None, default: str | None = None) -> str | None:
    if not name:
        return default
    backend = _keyring()
    if backend is not None:
        try:
            value = backend.get_password(SERVICE, name)
        except Exception:  # noqa: BLE001 - a locked/missing backend must not break callers
            value = None
        if value:
            _remember(value)
            return value
    value = os.environ.get(name, default)
    _remember(value)
    return value


def set_secret(name: str, value: str, *, settings=None) -> None:
    backend = _keyring()
    if backend is None:
        from .config import default_config_dir

        raise RuntimeError(
            "no keyring backend available; keep the value in "
            f"{default_config_dir() / '.env'} instead"
        )
    backend.set_password(SERVICE, name, value)
    record_key_name(name, settings=settings)


def probe_keyring_secret(name: str) -> tuple[bool, str | None, str]:
    """Check ``name`` in the OS keyring, distinguishing absence from backend failure.

    Returns ``(ok, value_or_none, error_detail)``. ``ok=False`` means the keyring
    is unavailable, locked, or errored and callers must fail closed.
    """
    backend = _keyring()
    if backend is None:
        return False, None, "keyring backend unavailable"
    try:
        val = backend.get_password(SERVICE, name)
        return True, (val or None), ""
    except Exception as exc:  # noqa: BLE001
        return False, None, f"keyring lookup failed for {name}: {type(exc).__name__}: {exc}"


def delete_secret_strict(name: str) -> tuple[bool, str]:
    """Delete ``name`` from the OS keyring, returning ``(ok, error_detail)``."""
    backend = _keyring()
    if backend is None:
        return False, "keyring backend unavailable"
    try:
        existing = backend.get_password(SERVICE, name)
    except Exception as exc:  # noqa: BLE001
        return False, f"keyring lookup failed for {name}: {exc}"
    if not existing:
        return True, "not present"
    try:
        backend.delete_password(SERVICE, name)
        return True, "deleted"
    except Exception as exc:  # noqa: BLE001
        return False, f"keyring delete failed for {name}: {exc}"


def delete_secret(name: str) -> bool:
    backend = _keyring()
    if backend is None:
        return False
    try:
        backend.delete_password(SERVICE, name)
        return True
    except Exception:  # noqa: BLE001 - missing entry / unsupported backend
        return False


def source_of(name: str | None) -> str | None:
    """Where a secret would come from: ``"keyring"`` | ``"env"`` | ``None`` (never a value)."""
    if not name:
        return None
    backend = _keyring()
    if backend is not None:
        try:
            if backend.get_password(SERVICE, name):
                return "keyring"
        except Exception:  # noqa: BLE001
            pass
    if os.environ.get(name):
        return "env"
    return None


def _known_secret_names(settings) -> list[str]:
    from .providers import PROVIDERS

    names: list[str] = []
    for spec in PROVIDERS.values():
        env = spec.get("api_key_env")
        if env:
            names.append(env)
    names.extend([settings.telegram.token_env, settings.web.token_env])
    ordered: list[str] = []
    for name in names:
        if name and name not in ordered:
            ordered.append(name)
    return ordered


def known_secret_names(settings) -> list[str]:
    """The secret names Atlas knows about, never their values.

    The public name for :func:`_known_secret_names`, for screens that list
    where each key comes from.
    """
    return _known_secret_names(settings)


KEY_NAMES_FILENAME = "key-names.json"


def key_name_index_path(settings) -> "Path":
    from pathlib import Path

    return Path(settings.state_dir) / KEY_NAMES_FILENAME


def record_key_name(name: str, *, settings=None) -> None:
    """Append ``name`` (never a value!) to ``state/key-names.json`` (L2b)."""
    import json
    import tempfile
    from pathlib import Path
    from ._filelock import exclusive_lock

    if not name or not name.strip():
        return
    clean = name.strip()
    try:
        if settings is None:
            try:
                from .browser.actions import active_settings
                settings = active_settings()
            except Exception:  # noqa: BLE001
                settings = None
        if settings is not None:
            state_dir = Path(settings.state_dir)
        else:
            from .config import default_state_dir
            state_dir = default_state_dir()
        state_dir.mkdir(parents=True, exist_ok=True)
        p = state_dir / KEY_NAMES_FILENAME
        with exclusive_lock(state_dir / ".key-names.lock"):
            existing: list[str] = []
            if p.exists():
                try:
                    data = json.loads(p.read_text(encoding="utf-8"))
                    if isinstance(data, dict) and isinstance(data.get("names"), list):
                        existing = [str(x) for x in data["names"] if isinstance(x, str) and x.strip()]
                except (OSError, ValueError):
                    existing = []
            if clean not in existing:
                existing.append(clean)
            fd, tmp = tempfile.mkstemp(prefix=".key-names.", suffix=".writing", dir=state_dir)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(json.dumps({"names": existing}, indent=2) + "\n")
                if os.name != "nt":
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
    except OSError:
        pass


def read_key_name_index(settings) -> list[str]:
    """Read the recorded secret *names* (never values) from ``state/key-names.json``."""
    import json

    p = key_name_index_path(settings)
    if not p.exists():
        return []
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        names = data.get("names") if isinstance(data, dict) else None
        if isinstance(names, list):
            return [str(n) for n in names if isinstance(n, str) and n.strip()]
    except (OSError, ValueError, TypeError):
        pass
    return []


def register_known_secrets(settings) -> None:
    """Load (and so register) every secret Atlas knows about, whether or not this process
    uses it: `atlas run` never reads the web token, but must still mask it if a reply or
    a file contains it. Missing ones are simply skipped."""
    for name in _known_secret_names(settings):
        try:
            get_secret(name)
        except Exception:  # noqa: BLE001 - a locked keyring must not stop Atlas
            pass
