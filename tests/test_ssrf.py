"""Adversarial unit tests for the zero-trust SSRF URL guard."""

from __future__ import annotations

import pytest

from aegis_gateway.security.ssrf import SSRFBlockedError, redact_url, validate_url


def _public_resolver(_host: str, _port: int) -> list[str]:
    return ["93.184.216.34"]


@pytest.mark.parametrize(
    ("attack_url", "expected_prefix"),
    [
        # Cloud metadata endpoints (AWS IMDS, ECS, Alibaba, GCP, AWS IPv6 IMDS)
        ("http://169.254.169.254/latest/meta-data/iam/security-credentials/", "CLOUD_METADATA_IP"),
        ("http://169.254.170.2/v2/credentials", "CLOUD_METADATA_IP"),
        ("http://100.100.100.200/latest/meta-data/", "CLOUD_METADATA_IP"),
        ("http://[fd00:ec2::254]/latest/meta-data/", "CLOUD_METADATA_IP"),
        ("http://metadata.google.internal/computeMetadata/v1/", "BLOCKED_HOSTNAME"),
        ("http://metadata.goog/computeMetadata/v1/", "BLOCKED_HOSTNAME"),
        # IPv4-mapped IPv6 bypass attempts
        ("http://[::ffff:169.254.169.254]/latest/meta-data/", "IPV4_MAPPED_CLOUD_METADATA_IP"),
        ("http://[::ffff:127.0.0.1]:8080/admin", "IPV4_MAPPED_PRIVATE_OR_RESERVED_IPV4"),
        ("http://[::ffff:10.0.0.1]/internal", "IPV4_MAPPED_PRIVATE_OR_RESERVED_IPV4"),
        # Obfuscated IPv4 notations (decimal, hex, octal, short-form)
        ("http://2852039166/latest/meta-data/", "CLOUD_METADATA_IP"),
        ("http://0xa9fea9fe/latest/meta-data/", "CLOUD_METADATA_IP"),
        ("http://0251.0376.0251.0376/latest/meta-data/", "CLOUD_METADATA_IP"),
        ("http://127.1/admin", "PRIVATE_OR_RESERVED_IPV4"),
        ("http://0/admin", "PRIVATE_OR_RESERVED_IPV4"),
        # Private RFC-1918, CGNAT, loopback, link-local, IPv6 ULA
        ("http://127.0.0.1:8000/metrics", "PRIVATE_OR_RESERVED_IPV4"),
        ("http://[::1]:8000/metrics", "PRIVATE_OR_RESERVED_IPV6"),
        ("http://10.0.0.5/secrets", "PRIVATE_OR_RESERVED_IPV4"),
        ("http://172.16.0.10/k8s", "PRIVATE_OR_RESERVED_IPV4"),
        ("http://192.168.1.1/router", "PRIVATE_OR_RESERVED_IPV4"),
        ("http://100.64.0.1/cgnat", "PRIVATE_OR_RESERVED_IPV4"),
        ("http://[fc00::1]/ula", "PRIVATE_OR_RESERVED_IPV6"),
        ("http://[fe80::1]/link-local", "PRIVATE_OR_RESERVED_IPV6"),
        # Internal/Kubernetes service hostnames
        ("http://localhost:8001/v1/chat/completions", "BLOCKED_HOSTNAME"),
        ("http://llm-stub.default.svc.cluster.local:8001/", "BLOCKED_HOSTNAME"),
        ("http://redis.internal:6379/", "BLOCKED_HOSTNAME"),
        # Dangerous URI schemes
        ("file:///etc/passwd", "DISALLOWED_SCHEME"),
        ("gopher://127.0.0.1:6379/_INFO", "DISALLOWED_SCHEME"),
        ("dict://127.0.0.1:11211/stat", "DISALLOWED_SCHEME"),
        ("ftp://example.com/secret.txt", "DISALLOWED_SCHEME"),
        ("javascript:alert(1)", "DISALLOWED_SCHEME"),
        # Embedded credentials in URL
        ("https://admin:supersecret@example.com/private", "CREDENTIALS_IN_URL"),
        # Control characters
        ("https://example.com/\r\nX-Injected: true", "CONTROL_CHAR_IN_URL"),
    ],
)
def test_ssrf_blocks_adversarial_urls(attack_url: str, expected_prefix: str) -> None:
    with pytest.raises(SSRFBlockedError) as exc_info:
        validate_url(attack_url, resolver=_public_resolver)
    assert exc_info.value.reason_code == expected_prefix


def test_ssrf_blocks_dns_rebinding_mixed_records() -> None:
    """If a domain returns one public IP and one private/IMDS IP, it must be blocked."""

    def mixed_resolver(_host: str, _port: int) -> list[str]:
        return ["93.184.216.34", "169.254.169.254"]

    with pytest.raises(SSRFBlockedError) as exc_info:
        validate_url("https://rebind.attacker.example/data", resolver=mixed_resolver)
    assert exc_info.value.reason_code == "DNS_CLOUD_METADATA_IP"


def test_ssrf_allows_verified_public_https_url() -> None:
    validated = validate_url("https://example.com/api/v1/status", resolver=_public_resolver)
    assert validated.scheme == "https"
    assert validated.host == "example.com"
    assert validated.port == 443
    assert validated.resolved_ips == ("93.184.216.34",)


def test_redact_url_scrubs_credentials_and_sensitive_query_params() -> None:
    raw = "https://alice:hunter2@api.example.com/v1?api_key=sk-live-123&token=abc&page=2"
    redacted = redact_url(raw)
    assert "alice" not in redacted
    assert "hunter2" not in redacted
    assert "sk-live-123" not in redacted
    assert "abc" not in redacted
    assert "page=2" in redacted
    assert "%5BREDACTED%5D" in redacted or "[REDACTED]" in redacted
