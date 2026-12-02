"""Every redaction matcher, including uncapped output, has a linear budget."""
import gc
import os
from time import perf_counter, process_time

# CPU time of this process (ignores other load), except on Windows, where that clock ticks only every
# 1/64 s: too coarse for these sizes, so a step from one tick to three would read as "three times slower".
clock = perf_counter if os.name == "nt" else process_time
import pytest
from atlas.providers import errors

# One hostile input per regex family, including helpers and the decode path.
INPUTS = {
    'userinfo': lambda n: ('a://b:' * (n // 6 + 1))[:n],
    'jwt': lambda n: ('eyJ' + 'a-eyJ' * (n // 5 + 1))[:n],
    'sensitive_kv': lambda n: ('api_key="' + 'a' * n)[:n],
    'auth_header': lambda n: ('Authorization: ' + 'a' * n)[:n],
    'auth_scheme': lambda n: ('Bearer ' * (n // 7 + 1))[:n],
    'prefixed_key': lambda n: ('sk-' + 'a' * n)[:n],
    'prefix_start_next_chunk': lambda n: ('sk-abc\n' + 'abc\n' * n)[:n],
    'candidate_model': lambda n: ('abc-' * n)[:n],
    'uuid': lambda n: ('12345678-' * n)[:n],
    'html_value': lambda n: ('name="api_key" ' * n)[:n],
    'decode_unit': lambda n: ('%61\\u0061+' * n)[:n],
    'wrapped_leading_chunk': lambda n: ('api_key=abc12345\n' + 'a' * n)[:n],
    'whitespace': lambda n: ('key' + ' ' * n)[:n],
    'quotes': lambda n: ('"\'' * n)[:n],
    'known_secret': lambda n: ('registered-secret-1234 ' * n)[:n],
}


def measure(function, text):
    # Warm caches and measure batches; disable cyclic GC so allocation thresholds
    # do not turn a linear decoder into an apparent superlinear timing sample.
    function(text)
    samples = []
    enabled = gc.isenabled()
    gc.disable()
    try:
        for _ in range(7):
            start = clock()
            for _ in range(3):
                function(text)
            samples.append((clock() - start) / 3)
    finally:
        if enabled:
            gc.enable()
    return min(samples)



@pytest.mark.parametrize('name', INPUTS)
# The uncached core: redact_secrets() caches per text, so timing it repeatedly on one
# input would measure the cache, not the matcher.
@pytest.mark.parametrize('function', [errors.sanitize, errors._redact_secrets_uncached])
def test_growth_and_absolute_budget(name, function, fastest):
    errors.register_secret('registered-secret-1234')
    try:
        times = [measure(function, INPUTS[name](n * 1024)) for n in (50, 100, 200)]
    finally:
        errors.reset_known_secrets()
    wall = fastest(function, INPUTS[name](200 * 1024), under=.5)
    # 200 KB takes about 0.1 s on a developer laptop and up to 0.3 s on a slow CI runner.
    # The quadratic bugs this guards against took 6.7 s and 34 s; the growth check below is
    # the main guard, so the absolute budget only has to rule out those.
    assert wall < .5, wall
    assert times[-1] < .5, times
    assert all(b / a < 3 for a, b in zip(times, times[1:])), times


# The uncached core: redact_secrets() caches per text, so timing it repeatedly on one
# input would measure the cache, not the matcher.
@pytest.mark.parametrize('function', [errors.sanitize, errors._redact_secrets_uncached])
@pytest.mark.parametrize('text', ['a://b:' * 33334, 'eyJ' + 'a-eyJ' * 40000])
def test_exact_repros(function, text, fastest):
    elapsed = fastest(function, text, under=.2)
    assert elapsed < .2, elapsed
