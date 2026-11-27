from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _fake_keyring(monkeypatch):
    """Never touch the real OS keychain in tests; use an in-memory stand-in."""
    import atlas.secrets as secrets

    class FakeKeyring:
        def __init__(self) -> None:
            self.store: dict[tuple[str, str], str] = {}

        def get_password(self, service: str, name: str):
            return self.store.get((service, name))

        def set_password(self, service: str, name: str, value: str) -> None:
            self.store[(service, name)] = value

        def delete_password(self, service: str, name: str) -> None:
            if (service, name) not in self.store:
                raise KeyError(name)
            del self.store[(service, name)]

    fake = FakeKeyring()
    monkeypatch.setattr(secrets, "_keyring", lambda: fake)
    return fake


@pytest.fixture(autouse=True)
def _isolated_home(monkeypatch, tmp_path):
    for name in ("HOME", "USERPROFILE", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_RUNTIME_DIR", "APPDATA", "LOCALAPPDATA"):
        path = tmp_path / ".atlas-test-env" / name
        path.mkdir(parents=True)
        monkeypatch.setenv(name, str(path))



@pytest.fixture(autouse=True)
def _fresh_registered_secrets():
    """Registered secrets are process-wide; a value one test registers must not mask
    another test's output."""
    from atlas.providers.errors import reset_known_secrets

    reset_known_secrets()
    yield
    reset_known_secrets()
