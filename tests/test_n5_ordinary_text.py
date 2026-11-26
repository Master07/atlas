import pytest
from atlas.providers.errors import sanitize


@pytest.mark.parametrize('text,expected', [
    ('Use sk-short labels during 2026 testing.', 'Use sk-short labels during 2026 testing.'),
    ('Bearer abcdefgh authentication rejected; retry tomorrow.', 'Bearer [redacted] authentication rejected; retry tomorrow.'),
    ('Authorization: Bearer abcdefgh ijklmnop qrstuvwx', 'Authorization: [redacted]'),
    ('sk-abcdefgh\n12345678\nijklmnop\n90123456', '[redacted]'),
    ('Use sk-abc 12345678 labels during 2026 testing.', 'Use sk-abc 12345678 labels during 2026 testing.'),
    ('sk-' + 'a'*16 + ' labels during 2026 testing.', '[redacted] labels during 2026 testing.'),
])
def test_compatibility_keeps_prose(text, expected):
    assert sanitize(text) == expected


def test_authorization_header_owns_the_entire_line():
    text = 'Authorization: Bearer ' + 'abcdefgh '*600 + 'qrstuvwx\nNext steps remain ordinary.'
    assert sanitize(text) == 'Authorization: [redacted] Next steps remain ordinary.'
