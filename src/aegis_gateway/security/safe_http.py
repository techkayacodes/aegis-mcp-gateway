"""Safe outbound HTTP fetcher with per-hop SSRF redirect validation and byte limits."""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urljoin

import httpx

from aegis_gateway.security.ssrf import (
    ResolverFn,
    SSRFBlockedError,
    default_dns_resolver,
    redact_url,
    validate_url,
)


@dataclass(frozen=True, slots=True)
class SafeFetchResult:
    """Bounded response payload returned after zero-trust validation."""

    final_url: str
    status_code: int
    content_type: str
    body_preview: str
    bytes_read: int
    truncated: bool


async def safe_fetch_url(
    raw_url: str,
    *,
    timeout_seconds: float = 5.0,
    max_bytes: int = 1_048_576,
    max_redirects: int = 3,
    resolver: ResolverFn = default_dns_resolver,
    transport: httpx.AsyncBaseTransport | None = None,
) -> SafeFetchResult:
    """Fetch a URL while enforcing SSRF validation on the initial target and every redirect hop."""
    current_url = raw_url
    headers = {"User-Agent": "Aegis-MCP-Gateway/0.1"}

    async with httpx.AsyncClient(
        timeout=httpx.Timeout(timeout_seconds),
        follow_redirects=False,
        transport=transport,
    ) as client:
        for _hop in range(max_redirects + 1):
            validated = validate_url(current_url, resolver=resolver)

            async with client.stream("GET", validated.url, headers=headers) as response:
                if response.status_code in {301, 302, 303, 307, 308}:
                    location = response.headers.get("location")
                    if not location:
                        raise SSRFBlockedError(
                            "INVALID_REDIRECT",
                            "Upstream returned redirect status without Location header",
                            validated.redacted_url,
                        )
                    current_url = urljoin(validated.url, location)
                    continue

                chunks: list[bytes] = []
                total = 0
                truncated = False
                async for chunk in response.aiter_bytes():
                    remaining = max_bytes - total
                    if len(chunk) > remaining:
                        if remaining > 0:
                            chunks.append(chunk[:remaining])
                            total += remaining
                        truncated = True
                        break
                    chunks.append(chunk)
                    total += len(chunk)

                raw_body = b"".join(chunks)
                preview = raw_body.decode("utf-8", errors="replace")[:4096]
                return SafeFetchResult(
                    final_url=validated.redacted_url,
                    status_code=response.status_code,
                    content_type=response.headers.get("content-type", "application/octet-stream"),
                    body_preview=preview,
                    bytes_read=total,
                    truncated=truncated,
                )

    raise SSRFBlockedError(
        "TOO_MANY_REDIRECTS",
        f"Exceeded maximum allowed redirects ({max_redirects})",
        redact_url(current_url),
    )
