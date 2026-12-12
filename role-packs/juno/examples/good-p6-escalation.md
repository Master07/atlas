# Example: asking when stuck (P6)

I've stopped on this issue and need a decision.

- What I checked: the reported formatting bug reproduces with a new test.
- What blocks me: `test_cache_expiry`, which this issue doesn't touch, passes and fails on unmodified code
  across runs (`python -m pytest -q tests/test_cache.py`: 1 failed, then 1 passed).
- What I need: should I go ahead with the formatting fix while `test_cache_expiry` is looked at separately?

I haven't pushed anything.
