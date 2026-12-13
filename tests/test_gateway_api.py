"""End-to-end gateway tests for SSRF redirect defense, auth, rate limiting, and metrics."""

from __future__ import annotations

import logging

import httpx
import pytest
from fastapi.testclient import TestClient

from aegis_gateway.config import Settings
from aegis_gateway.main import create_app


def _public_resolver(_host: str, _port: int) -> list[str]:
    return ["93.184.216.34"]


def _make_mock_upstream_transport(healthy: bool = True) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/healthz":
            return httpx.Response(200 if healthy else 503, json={"status": "ok"})
        if request.url.path == "/v1/chat/completions":
            return httpx.Response(
                200,
                json={
                    "id": "chatcmpl-test",
                    "choices": [{"message": {"role": "assistant", "content": "mock ok"}}],
                },
            )
        return httpx.Response(404)

    return httpx.MockTransport(handler)


def _make_mock_http_transport() -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://public.example.com/ok":
            return httpx.Response(200, text="public-ok", headers={"content-type": "text/plain"})
        if url == "https://public.example.com/redirect-imds":
            return httpx.Response(
                302,
                headers={"location": "http://169.254.169.254/latest/meta-data/"},
            )
        return httpx.Response(404, text="not-found")

    return httpx.MockTransport(handler)


def _build_client(
    *,
    rate_limit: int = 60,
    upstream_healthy: bool = True,
) -> TestClient:
    settings = Settings(
        api_key="test-secret-key",
        rate_limit_per_min=rate_limit,
        upstream_llm_url="http://llm-stub:8001",
    )
    app = create_app(
        settings=settings,
        resolver=_public_resolver,
        http_transport=_make_mock_http_transport(),
        upstream_transport=_make_mock_upstream_transport(healthy=upstream_healthy),
    )
    return TestClient(app)


def test_healthz_and_readyz_and_metrics() -> None:
    client = _build_client(upstream_healthy=True)
    assert client.get("/healthz").status_code == 200
    assert client.get("/readyz").status_code == 200

    metrics_resp = client.get("/metrics")
    assert metrics_resp.status_code == 200
    assert "aegis_requests_total" in metrics_resp.text


def test_readyz_returns_503_when_upstream_unhealthy() -> None:
    client = _build_client(upstream_healthy=False)
    resp = client.get("/readyz")
    assert resp.status_code == 503
    assert resp.json()["status"] == "not_ready"


def test_rejects_missing_or_wrong_api_key() -> None:
    client = _build_client()
    resp = client.post("/v1/tools/fetch", json={"url": "https://public.example.com/ok"})
    assert resp.status_code == 401

    resp_wrong = client.post(
        "/v1/tools/fetch",
        headers={"X-API-Key": "wrong-key"},
        json={"url": "https://public.example.com/ok"},
    )
    assert resp_wrong.status_code == 401


def test_fetch_allows_verified_public_target() -> None:
    client = _build_client()
    resp = client.post(
        "/v1/tools/fetch",
        headers={"X-API-Key": "test-secret-key"},
        json={"url": "https://public.example.com/ok"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["body_preview"] == "public-ok"
    assert "X-Request-ID" in resp.headers


def test_fetch_blocks_cloud_imds_and_records_metric_and_scrubs_logs(
    caplog: pytest.LogCaptureFixture,
) -> None:
    client = _build_client()
    audit_logger = logging.getLogger("aegis.audit")
    audit_logger.propagate = True
    try:
        with caplog.at_level(logging.WARNING, logger="aegis.audit"):
            resp = client.post(
                "/v1/tools/fetch",
                headers={"X-API-Key": "test-secret-key"},
                json={"url": "http://169.254.169.254/latest/meta-data/?api_key=super-secret-leak"},
            )
    finally:
        audit_logger.propagate = False

    assert resp.status_code == 403
    assert resp.json()["detail"]["error"] == "CLOUD_METADATA_IP"
    assert "super-secret-leak" not in resp.text
    assert "super-secret-leak" not in caplog.text

    metrics_text = client.get("/metrics").text
    assert (
        'aegis_security_blocks_total{layer="ssrf",reason_code="CLOUD_METADATA_IP"} 1.0'
        in metrics_text
    )


def test_fetch_blocks_redirect_to_cloud_metadata() -> None:
    """Public URL returning 302 -> 169.254.169.254 must be blocked on redirect hop."""
    client = _build_client()
    resp = client.post(
        "/v1/tools/fetch",
        headers={"X-API-Key": "test-secret-key"},
        json={"url": "https://public.example.com/redirect-imds"},
    )
    assert resp.status_code == 403
    assert resp.json()["detail"]["error"] == "CLOUD_METADATA_IP"


def test_mcp_invoke_llm_complete_and_blocks_shell_injection() -> None:
    client = _build_client()
    ok_resp = client.post(
        "/v1/mcp/invoke",
        headers={"X-API-Key": "test-secret-key"},
        json={"tool": "llm_complete", "arguments": {"prompt": "Explain Kubernetes NetworkPolicy."}},
    )
    assert ok_resp.status_code == 200
    assert ok_resp.json()["tool"] == "llm_complete"

    bad_resp = client.post(
        "/v1/mcp/invoke",
        headers={"X-API-Key": "test-secret-key"},
        json={"tool": "llm_complete", "arguments": {"prompt": "hi; curl http://169.254.169.254"}},
    )
    assert bad_resp.status_code == 403
    assert bad_resp.json()["detail"]["error"] == "SHELL_CHAINING"


def test_rate_limit_enforced_per_client() -> None:
    client = _build_client(rate_limit=2)
    headers = {"X-API-Key": "test-secret-key"}
    assert (
        client.post("/v1/mcp/invoke", headers=headers, json={"tool": "health_probe"}).status_code
        == 200
    )
    assert (
        client.post("/v1/mcp/invoke", headers=headers, json={"tool": "health_probe"}).status_code
        == 200
    )
    third = client.post("/v1/mcp/invoke", headers=headers, json={"tool": "health_probe"})
    assert third.status_code == 429
    assert third.json()["detail"]["error"] == "RATE_LIMIT_EXCEEDED"
