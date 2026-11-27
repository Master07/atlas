"""Local timing probe: .venv/bin/python tests/sanitize_timing.py (no services)."""
import time
from atlas.providers.errors import sanitize

INPUTS = {
    "key spaces": "key" + " " * 200_000,
    "key quote spaces": "key" + " " * 100_000 + '"' + " " * 100_000,
    "prefix chunks": "sk-" + " a" * 100_000,
    "Bearer": "Bearer " * 30_000,
    "equals": "=" * 200_000,
    "quotes": '"\'' * 100_000,
}
if __name__ == "__main__":
    for name, text in INPUTS.items():
        start = time.perf_counter()
        sanitize(text)
        elapsed = time.perf_counter() - start
        print(f"{name}: {elapsed * 1000:.2f} ms")
        assert elapsed < .2
