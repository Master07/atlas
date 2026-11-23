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
