import pytest
from atlas.providers.errors import sanitize
@pytest.mark.parametrize('text', [
"The task-run failed; retry after fixing input.",
"This is a risk-free retry window; try again in 20 seconds",
"Unknown key: top_p. Use a number between 0 and 1.",
"The key: model is required in the request body",
"Your plan only supports basic models such as gpt-5-mini",
"/tmp/key=notes/report.md: could not open file",
"sk-short is a label and SK-ABCDEFGHIJKLMNOPQRSTUVWXYZ is uppercase",
])
def test_ordinary_diagnostics(text):
    assert sanitize(text) == text

def test_sensitive_value_does_not_eat_sentence():
    assert sanitize('api_key=AbCdEf12-AbCdEf12-AbCdEf12 retry the request') == 'api_key=[redacted] retry the request'

def test_basic_requires_base64():
    assert sanitize('Basic YWxhZGRpbjpvcGVuc2VzYW1l next') == 'Basic [redacted] next'

def test_strong_prefix_keeps_following_prose():
    assert sanitize('sk-' + 'd'*48 + ' rejected for project') == '[redacted] rejected for project'

def test_bearer_keeps_following_prose():
    assert sanitize('Bearer ' + 'd'*48 + ' rejected for project') == 'Bearer [redacted] rejected for project'
