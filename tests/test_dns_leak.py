"""Unit tests for dns_leak probe helpers — no network, no platform assumptions."""

from __future__ import annotations

from tracezero.probes import dns_leak


def test_parse_resolver_lines_extracts_ipv4_and_ipv6() -> None:
    out = (
        "192.168.1.1\n"
        "\n"
        "10.0.0.53\r\n"
        "fe80::1\n"
        "fe80::1%12\n"
        "0.0.0.0\n"
        "::\n"
        "8.8.8.8\n"
        "192.168.1.1\n"
        "not-an-ip\n"
    )
    assert dns_leak._parse_resolver_lines(out) == [
        "192.168.1.1",
        "10.0.0.53",
        "fe80::1",
        "8.8.8.8",
    ]


def test_parse_resolver_lines_handles_empty_output() -> None:
    assert dns_leak._parse_resolver_lines("") == []
    assert dns_leak._parse_resolver_lines("   \n\n") == []


def test_is_private_handles_v4_and_v6() -> None:
    assert dns_leak._is_private("127.0.0.53")
    assert dns_leak._is_private("10.0.0.1")
    assert dns_leak._is_private("192.168.1.1")
    assert dns_leak._is_private("100.64.0.1")
    assert dns_leak._is_private("fe80::1")
    assert dns_leak._is_private("::1")
    assert not dns_leak._is_private("8.8.8.8")
    assert not dns_leak._is_private("2001:4860:4860::8888")


def test_read_windows_resolvers_never_raises(monkeypatch) -> None:
    """On a host without PowerShell the helper degrades to an empty list."""
    monkeypatch.setattr(dns_leak.subprocess, "run", _boom)
    assert dns_leak._read_windows_resolvers() == []


def _boom(*args, **kwargs):
    raise OSError("powershell not installed")


def test_read_system_resolvers_returns_list() -> None:
    resolvers = dns_leak._read_system_resolvers()
    assert isinstance(resolvers, list)
    assert all(isinstance(r, str) and r for r in resolvers)
