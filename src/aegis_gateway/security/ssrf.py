"""Zero-trust SSRF URL guard with cloud metadata, private-CIDR, and redirect defense."""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
ResolverFn = Callable[[str, int], list[str]]

ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})

# Explicit cloud provider metadata endpoints (AWS IMDSv1/v2, ECS, GCP, Alibaba, AWS IPv6 IMDS)
CLOUD_METADATA_IPS: frozenset[IPAddress] = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("169.254.170.2"),
        ipaddress.ip_address("100.100.100.200"),
        ipaddress.ip_address("fd00:ec2::254"),
    }
)

BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
        "instance-data.ec2.internal",
    }
)

BLOCKED_HOSTNAME_SUFFIXES: tuple[str, ...] = (
    ".localhost",
    ".local",
    ".internal",
    ".home.arpa",
    ".svc.cluster.local",
)

# Non-routable / private / special-purpose CIDR ranges
BLOCKED_IPV4_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("0.0.0.0/8"),  # "This" network
    ipaddress.IPv4Network("10.0.0.0/8"),  # RFC-1918
    ipaddress.IPv4Network("100.64.0.0/10"),  # CGNAT (RFC-6598)
    ipaddress.IPv4Network("127.0.0.0/8"),  # Loopback
    ipaddress.IPv4Network("169.254.0.0/16"),  # Link-local / Cloud IMDS
    ipaddress.IPv4Network("172.16.0.0/12"),  # RFC-1918
    ipaddress.IPv4Network("192.0.0.0/24"),  # IETF Protocol Assignments
    ipaddress.IPv4Network("192.0.2.0/24"),  # TEST-NET-1
    ipaddress.IPv4Network("192.168.0.0/16"),  # RFC-1918
    ipaddress.IPv4Network("198.18.0.0/15"),  # Benchmarking
    ipaddress.IPv4Network("198.51.100.0/24"),  # TEST-NET-2
    ipaddress.IPv4Network("203.0.113.0/24"),  # TEST-NET-3
    ipaddress.IPv4Network("224.0.0.0/4"),  # Multicast
    ipaddress.IPv4Network("240.0.0.0/4"),  # Reserved / Broadcast
)

BLOCKED_IPV6_NETWORKS: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("::/128"),  # Unspecified
    ipaddress.IPv6Network("::1/128"),  # Loopback
    ipaddress.IPv6Network("64:ff9b::/96"),  # NAT64
    ipaddress.IPv6Network("100::/64"),  # Discard-Only
    ipaddress.IPv6Network("fc00::/7"),  # Unique Local Address (ULA)
    ipaddress.IPv6Network("fe80::/10"),  # Link-Local
    ipaddress.IPv6Network("ff00::/8"),  # Multicast
)

SENSITIVE_QUERY_KEYS: frozenset[str] = frozenset(
    {
        "api_key",
        "apikey",
        "key",
        "token",
        "access_token",
        "auth",
        "secret",
        "password",
        "passwd",
        "pwd",
        "sig",
        "signature",
        "x-amz-security-token",
        "x-amz-signature",
    }
)


class SSRFBlockedError(ValueError):
    """Raised when a target URL violates the zero-trust SSRF policy."""

    def __init__(self, reason_code: str, message: str, redacted_url: str) -> None:
        super().__init__(message)
        self.reason_code = reason_code
        self.message = message
        self.redacted_url = redacted_url


@dataclass(frozen=True, slots=True)
class ValidatedTarget:
    """Result of successful SSRF validation."""

    url: str
    redacted_url: str
    scheme: str
    host: str
    port: int
    resolved_ips: tuple[str, ...]


def redact_url(raw_url: str) -> str:
    """Scrub embedded credentials and sensitive query parameters before logging."""
    try:
        parsed = urlsplit(raw_url.strip())
    except ValueError:
        return "<unparseable-url>"

    if not parsed.scheme and not parsed.netloc:
        return "<invalid-url>"

    # Rebuild netloc strictly without userinfo
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    try:
        port = parsed.port
    except ValueError:
        port = None
    safe_netloc = f"{host}:{port}" if port is not None else host
    if parsed.username is not None or parsed.password is not None:
        safe_netloc = f"[REDACTED]@{safe_netloc}"

    # Scrub sensitive query parameters
    if parsed.query:
        pairs = parse_qsl(parsed.query, keep_blank_values=True)
        scrubbed = [(k, "[REDACTED]" if k.lower() in SENSITIVE_QUERY_KEYS else v) for k, v in pairs]
        safe_query = urlencode(scrubbed)
    else:
        safe_query = ""

    return urlunsplit((parsed.scheme.lower(), safe_netloc, parsed.path, safe_query, ""))


def _parse_obfuscated_ipv4(host: str) -> ipaddress.IPv4Address | None:
    """Parse standard, short (127.1), decimal (2852039166), hex (0xa9fea9fe), or octal IPv4."""
    if not host or any(c.isspace() for c in host):
        return None
    parts = host.split(".")
    if len(parts) > 4:
        return None

    try:
        values: list[int] = []
        for part in parts:
            if not part:
                return None
            if part.startswith(("0x", "0X")):
                val = int(part, 16)
            elif len(part) > 1 and part.startswith("0") and all(c in "01234567" for c in part):
                val = int(part, 8)
            elif part.isdigit():
                val = int(part, 10)
            else:
                return None
            if val < 0:
                return None
            values.append(val)

        if len(values) == 1:
            num = values[0]
            if num > 0xFFFFFFFF:
                return None
            return ipaddress.IPv4Address(num)
        if len(values) == 2:
            if values[0] > 0xFF or values[1] > 0xFFFFFF:
                return None
            return ipaddress.IPv4Address((values[0] << 24) | values[1])
        if len(values) == 3:
            if values[0] > 0xFF or values[1] > 0xFF or values[2] > 0xFFFF:
                return None
            return ipaddress.IPv4Address((values[0] << 24) | (values[1] << 16) | values[2])
        if len(values) == 4:
            if any(v > 0xFF for v in values):
                return None
            return ipaddress.IPv4Address(
                (values[0] << 24) | (values[1] << 16) | (values[2] << 8) | values[3]
            )
    except (ValueError, ipaddress.AddressValueError):
        return None
    return None


def _try_parse_ip(host: str) -> IPAddress | None:
    cleaned = host.strip("[]")
    try:
        return ipaddress.ip_address(cleaned)
    except ValueError:
        return _parse_obfuscated_ipv4(cleaned)


def classify_blocked_ip(ip: IPAddress) -> tuple[str, str] | None:
    """Return (reason_code, detail) if an IP address is disallowed, else None."""
    if ip in CLOUD_METADATA_IPS:
        return ("CLOUD_METADATA_IP", f"Blocked cloud metadata IP: {ip}")

    if isinstance(ip, ipaddress.IPv6Address):
        # Unwrap IPv4-mapped IPv6 addresses (e.g., ::ffff:169.254.169.254 or ::ffff:127.0.0.1)
        if ip.ipv4_mapped is not None:
            mapped_result = classify_blocked_ip(ip.ipv4_mapped)
            if mapped_result is not None:
                code, detail = mapped_result
                return (f"IPV4_MAPPED_{code}", f"Blocked IPv4-mapped IPv6 ({ip}): {detail}")

        # Unwrap 6to4 (2002::/16) embedded IPv4
        if ip.sixtofour is not None:
            sixtofour_result = classify_blocked_ip(ip.sixtofour)
            if sixtofour_result is not None:
                code, detail = sixtofour_result
                return (f"SIXTOFOUR_{code}", f"Blocked 6to4 IPv6 ({ip}): {detail}")

        # Unwrap Teredo (2001::/32) embedded IPv4
        if ip.teredo is not None:
            for embedded in ip.teredo:
                teredo_result = classify_blocked_ip(embedded)
                if teredo_result is not None:
                    code, detail = teredo_result
                    return (f"TEREDO_{code}", f"Blocked Teredo IPv6 ({ip}): {detail}")

        for net6 in BLOCKED_IPV6_NETWORKS:
            if ip in net6:
                return ("PRIVATE_OR_RESERVED_IPV6", f"Blocked non-public IPv6 {ip} in {net6}")
        if not ip.is_global:
            return ("NON_GLOBAL_IPV6", f"Blocked non-global IPv6 address: {ip}")
        return None

    for net4 in BLOCKED_IPV4_NETWORKS:
        if ip in net4:
            return ("PRIVATE_OR_RESERVED_IPV4", f"Blocked non-public IPv4 {ip} in {net4}")
    if not ip.is_global:
        return ("NON_GLOBAL_IPV4", f"Blocked non-global IPv4 address: {ip}")
    return None


def default_dns_resolver(host: str, port: int) -> list[str]:
    """Resolve host to all IPv4/IPv6 addresses via system DNS."""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        ip_str = str(sockaddr[0])
        if ip_str not in ips:
            ips.append(ip_str)
    return ips


def validate_url(
    raw_url: str,
    *,
    resolver: ResolverFn = default_dns_resolver,
) -> ValidatedTarget:
    """Validate URL syntax, scheme, credentials, hostname, and resolved IPs against SSRF."""
    candidate = raw_url.strip()
    safe = redact_url(candidate)

    if not candidate or len(candidate) > 2048:
        raise SSRFBlockedError("INVALID_URL_LENGTH", "URL is empty or exceeds 2048 chars", safe)

    if any(ord(ch) < 32 or ord(ch) == 127 for ch in candidate):
        raise SSRFBlockedError("CONTROL_CHAR_IN_URL", "URL contains control characters", safe)

    try:
        parsed = urlsplit(candidate)
    except ValueError as exc:
        raise SSRFBlockedError("MALFORMED_URL", f"Malformed URL: {exc}", safe) from exc

    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise SSRFBlockedError(
            "DISALLOWED_SCHEME",
            f"Scheme '{scheme or '<empty>'}' is not permitted; only http/https allowed",
            safe,
        )

    if parsed.username is not None or parsed.password is not None:
        raise SSRFBlockedError(
            "CREDENTIALS_IN_URL",
            "Embedded credentials in URL userinfo are prohibited",
            safe,
        )

    host = (parsed.hostname or "").rstrip(".").lower()
    if not host:
        raise SSRFBlockedError("MISSING_HOST", "URL must specify a valid hostname", safe)

    try:
        port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise SSRFBlockedError("INVALID_PORT", f"Invalid port in URL: {exc}", safe) from exc

    if port < 1 or port > 65535:
        raise SSRFBlockedError("INVALID_PORT", f"Port {port} out of valid range", safe)

    # Reject explicit internal/metadata hostnames before touching DNS
    if host in BLOCKED_HOSTNAMES or host.endswith(BLOCKED_HOSTNAME_SUFFIXES):
        raise SSRFBlockedError(
            "BLOCKED_HOSTNAME",
            f"Hostname '{host}' is blocked by internal/metadata policy",
            safe,
        )

    # Handle literal IPs (including decimal, hex, octal, short IPv4, IPv4-mapped IPv6)
    literal_ip = _try_parse_ip(host)
    if literal_ip is not None:
        blocked = classify_blocked_ip(literal_ip)
        if blocked is not None:
            code, detail = blocked
            raise SSRFBlockedError(code, detail, safe)
        return ValidatedTarget(
            url=candidate,
            redacted_url=safe,
            scheme=scheme,
            host=host,
            port=port,
            resolved_ips=(str(literal_ip),),
        )

    # Resolve hostname and verify EVERY returned IP (prevents DNS rebinding / multi-A bypass)
    try:
        resolved = resolver(host, port)
    except OSError as exc:
        raise SSRFBlockedError(
            "DNS_RESOLUTION_FAILED",
            f"DNS lookup failed for '{host}': {exc}",
            safe,
        ) from exc

    if not resolved:
        raise SSRFBlockedError(
            "DNS_NO_RECORDS",
            f"DNS lookup returned no IP addresses for '{host}'",
            safe,
        )

    verified_ips: list[str] = []
    for ip_str in resolved:
        parsed_ip = _try_parse_ip(ip_str)
        if parsed_ip is None:
            raise SSRFBlockedError(
                "INVALID_RESOLVED_IP",
                f"Resolver returned unparseable IP '{ip_str}'",
                safe,
            )
        blocked = classify_blocked_ip(parsed_ip)
        if blocked is not None:
            code, detail = blocked
            raise SSRFBlockedError(f"DNS_{code}", f"Host '{host}' resolved to {detail}", safe)
        verified_ips.append(str(parsed_ip))

    return ValidatedTarget(
        url=candidate,
        redacted_url=safe,
        scheme=scheme,
        host=host,
        port=port,
        resolved_ips=tuple(verified_ips),
    )
