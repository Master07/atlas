from __future__ import annotations

from atlas.tools.shell import MAX_TIMEOUT, _clamp_timeout


def test_clamp_timeout_caps_upper_bound() -> None:
    assert _clamp_timeout(999999) == MAX_TIMEOUT


def test_clamp_timeout_floors_at_one() -> None:
    assert _clamp_timeout(0) == 1
    assert _clamp_timeout(-5) == 1


def test_clamp_timeout_passes_normal_values() -> None:
    assert _clamp_timeout(30) == 30
