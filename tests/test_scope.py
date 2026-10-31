from __future__ import annotations

from atlas.safety.scope import host_of, in_scope

ENTRIES = ["example.com", "*.wild.example", "10.0.0.0/24", "192.168.1.5"]


def test_exact_domain_matches() -> None:
    assert in_scope("example.com", ENTRIES)


def test_subdomain_matches_parent() -> None:
    assert in_scope("a.b.example.com", ENTRIES)


def test_similar_domain_is_not_matched() -> None:
    assert not in_scope("notexample.com", ENTRIES)


def test_url_is_parsed_to_host() -> None:
    assert in_scope("https://example.com/path?x=1", ENTRIES)


def test_port_is_stripped() -> None:
    assert in_scope("example.com:8443", ENTRIES)


def test_wildcard_matches_subdomain_and_base() -> None:
    assert in_scope("x.wild.example", ENTRIES)
    assert in_scope("wild.example", ENTRIES)


def test_cidr_range() -> None:
    assert in_scope("10.0.0.42", ENTRIES)
    assert not in_scope("10.0.1.5", ENTRIES)


def test_single_ip() -> None:
    assert in_scope("192.168.1.5", ENTRIES)


def test_out_of_scope() -> None:
    assert not in_scope("evil.example.net", ENTRIES)
    assert not in_scope("", ENTRIES)


def test_host_of_handles_userinfo_and_ipv6() -> None:
    assert host_of("https://user:pw@host.example:443/x") == "host.example"
    assert host_of("http://[2001:db8::1]:8080/") == "2001:db8::1"
