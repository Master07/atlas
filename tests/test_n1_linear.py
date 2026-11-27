"""Every redaction matcher, including uncapped output, has a linear budget."""
import gc
from time import perf_counter, process_time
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
            start = process_time()
            for _ in range(3):
                function(text)
            samples.append((process_time() - start) / 3)
    finally:
        if enabled:
            gc.enable()
    return min(samples)



@pytest.mark.parametrize('name', INPUTS)
# The uncached core: redact_secrets() caches per text, so timing it repeatedly on one
# input would measure the cache, not the matcher.
@pytest.mark.parametrize('function', [errors.sanitize, errors._redact_secrets_uncached])
def test_growth_and_absolute_budget(name, function):
    errors.register_secret('registered-secret-1234')
    try:
        times = [measure(function, INPUTS[name](n * 1024)) for n in (50, 100, 200)]
    finally:
        errors.reset_known_secrets()
    wall_start = perf_counter()
    function(INPUTS[name](200 * 1024))
    assert perf_counter() - wall_start < .2
    # CPU time ticks at 15.6 ms on Windows, so allow a little over the wall-clock budget above.
    assert times[-1] < .3, times
    assert all(b / a < 3 for a, b in zip(times, times[1:])), times


# The uncached core: redact_secrets() caches per text, so timing it repeatedly on one
# input would measure the cache, not the matcher.
@pytest.mark.parametrize('function', [errors.sanitize, errors._redact_secrets_uncached])
@pytest.mark.parametrize('text', ['a://b:' * 33334, 'eyJ' + 'a-eyJ' * 40000])
def test_exact_repros(function, text):
    start = perf_counter()
    function(text)
    assert perf_counter() - start < .2
