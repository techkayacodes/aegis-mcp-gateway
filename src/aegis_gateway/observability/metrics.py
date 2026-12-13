"""Prometheus metrics instrumentation for Aegis MCP Gateway."""

from __future__ import annotations

from prometheus_client import (
    CONTENT_TYPE_LATEST,
    CollectorRegistry,
    Counter,
    Histogram,
    generate_latest,
)


class GatewayMetrics:
    """Encapsulated Prometheus registry so tests and app instances stay isolated."""

    def __init__(self, registry: CollectorRegistry | None = None) -> None:
        self.registry = registry or CollectorRegistry()
        self.requests_total = Counter(
            "aegis_requests_total",
            "Total HTTP requests handled by Aegis MCP Gateway",
            ["method", "endpoint", "status"],
            registry=self.registry,
        )
        self.security_blocks_total = Counter(
            "aegis_security_blocks_total",
            "Total requests blocked by security controls",
            ["layer", "reason_code"],
            registry=self.registry,
        )
        self.rate_limit_rejections_total = Counter(
            "aegis_rate_limit_rejections_total",
            "Total requests rejected due to rate limiting",
            registry=self.registry,
        )
        self.request_duration_seconds = Histogram(
            "aegis_request_duration_seconds",
            "Request processing latency in seconds",
            ["endpoint"],
            buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0),
            registry=self.registry,
        )

    def render(self) -> tuple[bytes, str]:
        return generate_latest(self.registry), CONTENT_TYPE_LATEST
