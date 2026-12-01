"""Bound untrusted provider diagnostics before running linear regexes."""
import subprocess
import sys
import pytest


def _within_budget(script):
    """Run the timing script up to three times (each a fresh process); a busy machine can make one run slow, a
    real blow-up is slow every time. Returns the last result."""
    for _ in range(3):
        result = subprocess.run([sys.executable, '-c', script], capture_output=True, text=True, timeout=10)
        if result.returncode == 0:
            break
    return result

@pytest.mark.parametrize('expr', ["'key'+' '*200000", "'key'+' '*100000+'\"'+' '*100000", "'sk-'+' a'*100000", "'Bearer '*30000", "'='*200000", "'\"\\\''*100000"])
def test_adversarial_budget(expr):
    script = f'from atlas.providers.errors import sanitize; import time; s={expr}; t=time.perf_counter(); sanitize(s); elapsed=time.perf_counter()-t; print(elapsed); assert elapsed < .2'
    result = _within_budget(script)
    assert result.returncode == 0, result.stdout + result.stderr

@pytest.mark.parametrize('pattern', ['_SENSITIVE_KV', '_AUTH_SCHEME', '_PREFIXED_KEY', '_JWT', '_CANDIDATE_RUN'])
def test_each_regex_family_uncapped(pattern):
    # Test the regexes themselves as well as sanitize's input cap.
    script = f"""
from atlas.providers import errors
from time import perf_counter
inputs = ['key'+' '*200000, 'key'+' '*100000+'"'+' '*100000,
          'sk-'+' a'*100000, 'Bearer '*30000, '='*200000, '"\\\''*100000]
for text in inputs:
    start = perf_counter()
    list(getattr(errors, {pattern!r}).finditer(text))
    assert perf_counter() - start < .2
"""
    result = _within_budget(script)
    assert result.returncode == 0, result.stdout + result.stderr

def test_provider_input_budget_is_bytes():
    from atlas.providers.errors import sanitize
    assert len(sanitize('界' * 40000, limit=100000).encode('utf-8')) <= 64 * 1024
