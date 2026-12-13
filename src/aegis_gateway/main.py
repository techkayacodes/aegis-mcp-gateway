"""FastAPI entrypoint for Aegis MCP Gateway."""

from __future__ import annotations

import time
import uuid
from typing import Any

import httpx
from fastapi import FastAPI, Header, HTTPException, Request, Response, status
from pydantic import BaseModel, Field

from aegis_gateway import __version__
from aegis_gateway.config import Settings, get_settings
from aegis_gateway.observability.logging import configure_audit_logger, emit_audit_event
from aegis_gateway.observability.metrics import GatewayMetrics
from aegis_gateway.security.rate_limit import SlidingWindowRateLimiter, verify_api_key
from aegis_gateway.security.safe_http import safe_fetch_url
from aegis_gateway.security.ssrf import (
    ResolverFn,
    SSRFBlockedError,
    default_dns_resolver,
    redact_url,
)
from aegis_gateway.security.tool_guard import ToolPolicyError, validate_tool_invocation


class FetchRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048)


class MCPInvokeRequest(BaseModel):
    tool: str = Field(..., min_length=1, max_length=64)
    arguments: dict[str, Any] = Field(default_factory=dict)


def _client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def create_app(
    *,
    settings: Settings | None = None,
    resolver: ResolverFn = default_dns_resolver,
    http_transport: httpx.AsyncBaseTransport | None = None,
    upstream_transport: httpx.AsyncBaseTransport | None = None,
) -> FastAPI:
    """Application factory supporting dependency injection for deterministic testing."""
    cfg = settings or get_settings()
    audit_logger = configure_audit_logger(cfg.log_level)
    metrics = GatewayMetrics()
    rate_limiter = SlidingWindowRateLimiter(max_requests=cfg.rate_limit_per_min)

    app = FastAPI(
        title="Aegis MCP Gateway",
        version=__version__,
        description="Hardened, observable AI Agent & MCP Tool Gateway with zero-trust SSRF guards.",
        docs_url="/docs",
        redoc_url=None,
    )

    # Expose internals on app.state for tests and lifecycle hooks
    app.state.settings = cfg
    app.state.metrics = metrics
    app.state.rate_limiter = rate_limiter

    def _enforce_auth_and_rate_limit(
        request: Request,
        x_api_key: str | None,
        request_id: str,
        endpoint: str,
    ) -> tuple[str, int]:
        ip = _client_ip(request)
        if cfg.require_api_key and not verify_api_key(x_api_key, cfg.api_key):
            metrics.security_blocks_total.labels(layer="auth", reason_code="INVALID_API_KEY").inc()
            metrics.requests_total.labels(method="POST", endpoint=endpoint, status="401").inc()
            emit_audit_event(
                audit_logger,
                event="auth_check",
                decision="DENY",
                reason_code="INVALID_API_KEY",
                request_id=request_id,
                client_ip=ip,
                status_code=status.HTTP_401_UNAUTHORIZED,
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={"error": "INVALID_API_KEY", "message": "Missing or invalid X-API-Key"},
            )

        allowed, remaining = rate_limiter.allow(ip)
        if not allowed:
            metrics.rate_limit_rejections_total.inc()
            metrics.security_blocks_total.labels(
                layer="rate_limit", reason_code="RATE_LIMIT_EXCEEDED"
            ).inc()
            metrics.requests_total.labels(method="POST", endpoint=endpoint, status="429").inc()
            emit_audit_event(
                audit_logger,
                event="rate_limit",
                decision="RATE_LIMITED",
                reason_code="RATE_LIMIT_EXCEEDED",
                request_id=request_id,
                client_ip=ip,
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            )
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail={"error": "RATE_LIMIT_EXCEEDED", "message": "Too many requests"},
            )
        return ip, remaining

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        metrics.requests_total.labels(method="GET", endpoint="/healthz", status="200").inc()
        return {"status": "ok", "service": cfg.service_name, "version": __version__}

    @app.get("/readyz")
    async def readyz(response: Response) -> dict[str, Any]:
        upstream_ok = False
        try:
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(cfg.upstream_timeout_seconds),
                transport=upstream_transport,
            ) as client:
                r = await client.get(f"{cfg.upstream_llm_url.rstrip('/')}/healthz")
                upstream_ok = r.status_code == 200
        except httpx.HTTPError:
            upstream_ok = False

        if not upstream_ok:
            response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
            metrics.requests_total.labels(method="GET", endpoint="/readyz", status="503").inc()
            return {"status": "not_ready", "upstream_llm": "unreachable"}

        metrics.requests_total.labels(method="GET", endpoint="/readyz", status="200").inc()
        return {"status": "ready", "upstream_llm": "healthy"}

    @app.get("/metrics")
    async def prometheus_metrics() -> Response:
        body, content_type = metrics.render()
        return Response(content=body, media_type=content_type)

    @app.post("/v1/tools/fetch")
    async def tools_fetch(
        payload: FetchRequest,
        request: Request,
        response: Response,
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    ) -> dict[str, Any]:
        started = time.perf_counter()
        request_id = str(uuid.uuid4())
        endpoint = "/v1/tools/fetch"
        ip, remaining = _enforce_auth_and_rate_limit(request, x_api_key, request_id, endpoint)
        response.headers["X-Request-ID"] = request_id
        response.headers["X-RateLimit-Remaining"] = str(remaining)

        try:
            result = await safe_fetch_url(
                payload.url,
                timeout_seconds=cfg.http_timeout_seconds,
                max_bytes=cfg.max_response_bytes,
                max_redirects=cfg.max_redirects,
                resolver=resolver,
                transport=http_transport,
            )
        except SSRFBlockedError as exc:
            elapsed_ms = (time.perf_counter() - started) * 1000
            metrics.security_blocks_total.labels(layer="ssrf", reason_code=exc.reason_code).inc()
            metrics.requests_total.labels(method="POST", endpoint=endpoint, status="403").inc()
            metrics.request_duration_seconds.labels(endpoint=endpoint).observe(elapsed_ms / 1000)
            emit_audit_event(
                audit_logger,
                event="ssrf_guard",
                decision="DENY",
                reason_code=exc.reason_code,
                request_id=request_id,
                client_ip=ip,
                tool="http_fetch",
                redacted_target=exc.redacted_url,
                status_code=status.HTTP_403_FORBIDDEN,
                latency_ms=elapsed_ms,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "error": exc.reason_code,
                    "message": exc.message,
                    "target": exc.redacted_url,
                    "request_id": request_id,
                },
            ) from exc
        except httpx.HTTPError as exc:
            elapsed_ms = (time.perf_counter() - started) * 1000
            metrics.requests_total.labels(method="POST", endpoint=endpoint, status="502").inc()
            metrics.request_duration_seconds.labels(endpoint=endpoint).observe(elapsed_ms / 1000)
            emit_audit_event(
                audit_logger,
                event="upstream_fetch",
                decision="ERROR",
                reason_code="UPSTREAM_HTTP_ERROR",
                request_id=request_id,
                client_ip=ip,
                tool="http_fetch",
                redacted_target=redact_url(payload.url),
                status_code=status.HTTP_502_BAD_GATEWAY,
                latency_ms=elapsed_ms,
            )
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail={"error": "UPSTREAM_HTTP_ERROR", "message": "Upstream fetch failed"},
            ) from exc

        elapsed_ms = (time.perf_counter() - started) * 1000
        metrics.requests_total.labels(method="POST", endpoint=endpoint, status="200").inc()
        metrics.request_duration_seconds.labels(endpoint=endpoint).observe(elapsed_ms / 1000)
        emit_audit_event(
            audit_logger,
            event="ssrf_guard",
            decision="ALLOW",
            reason_code="VERIFIED_PUBLIC_TARGET",
            request_id=request_id,
            client_ip=ip,
            tool="http_fetch",
            redacted_target=result.final_url,
            status_code=result.status_code,
            latency_ms=elapsed_ms,
        )
        return {
            "request_id": request_id,
            "final_url": result.final_url,
            "status_code": result.status_code,
            "content_type": result.content_type,
            "bytes_read": result.bytes_read,
            "truncated": result.truncated,
            "body_preview": result.body_preview,
        }

    @app.post("/v1/mcp/invoke")
    async def mcp_invoke(
        payload: MCPInvokeRequest,
        request: Request,
        response: Response,
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    ) -> dict[str, Any]:
        started = time.perf_counter()
        request_id = str(uuid.uuid4())
        endpoint = "/v1/mcp/invoke"
        ip, remaining = _enforce_auth_and_rate_limit(request, x_api_key, request_id, endpoint)
        response.headers["X-Request-ID"] = request_id
        response.headers["X-RateLimit-Remaining"] = str(remaining)

        try:
            validate_tool_invocation(payload.tool, payload.arguments, cfg.allowed_tool_set)
        except ToolPolicyError as exc:
            elapsed_ms = (time.perf_counter() - started) * 1000
            metrics.security_blocks_total.labels(
                layer="tool_guard", reason_code=exc.reason_code
            ).inc()
            metrics.requests_total.labels(method="POST", endpoint=endpoint, status="403").inc()
            metrics.request_duration_seconds.labels(endpoint=endpoint).observe(elapsed_ms / 1000)
            emit_audit_event(
                audit_logger,
                event="mcp_tool_guard",
                decision="DENY",
                reason_code=exc.reason_code,
                request_id=request_id,
                client_ip=ip,
                tool=payload.tool,
                status_code=status.HTTP_403_FORBIDDEN,
                latency_ms=elapsed_ms,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "error": exc.reason_code,
                    "message": exc.message,
                    "tool": payload.tool,
                    "request_id": request_id,
                },
            ) from exc

        if payload.tool == "health_probe":
            elapsed_ms = (time.perf_counter() - started) * 1000
            metrics.requests_total.labels(method="POST", endpoint=endpoint, status="200").inc()
            metrics.request_duration_seconds.labels(endpoint=endpoint).observe(elapsed_ms / 1000)
            emit_audit_event(
                audit_logger,
                event="mcp_invoke",
                decision="ALLOW",
                reason_code="OK",
                request_id=request_id,
                client_ip=ip,
                tool=payload.tool,
                status_code=200,
                latency_ms=elapsed_ms,
            )
            return {"request_id": request_id, "tool": "health_probe", "result": {"status": "ok"}}

        if payload.tool == "http_fetch":
            url = payload.arguments.get("url")
            if not isinstance(url, str) or not url.strip():
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail={"error": "MISSING_URL", "message": "arguments.url must be a string"},
                )
            fetch_result = await tools_fetch(
                FetchRequest(url=url),
                request=request,
                response=response,
                x_api_key=x_api_key,
            )
            return {"request_id": request_id, "tool": "http_fetch", "result": fetch_result}

        if payload.tool == "llm_complete":
            prompt = payload.arguments.get("prompt")
            model = str(payload.arguments.get("model", "aegis-local-stub"))
            if not isinstance(prompt, str) or not prompt.strip():
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail={
                        "error": "MISSING_PROMPT",
                        "message": "arguments.prompt must be a non-empty string",
                    },
                )
            try:
                async with httpx.AsyncClient(
                    timeout=httpx.Timeout(cfg.upstream_timeout_seconds),
                    transport=upstream_transport,
                ) as client:
                    upstream_resp = await client.post(
                        f"{cfg.upstream_llm_url.rstrip('/')}/v1/chat/completions",
                        json={
                            "model": model,
                            "messages": [{"role": "user", "content": prompt}],
                        },
                    )
                    upstream_resp.raise_for_status()
                    data = upstream_resp.json()
            except httpx.HTTPError as exc:
                elapsed_ms = (time.perf_counter() - started) * 1000
                metrics.requests_total.labels(method="POST", endpoint=endpoint, status="502").inc()
                metrics.request_duration_seconds.labels(endpoint=endpoint).observe(
                    elapsed_ms / 1000
                )
                emit_audit_event(
                    audit_logger,
                    event="mcp_invoke",
                    decision="ERROR",
                    reason_code="UPSTREAM_LLM_UNAVAILABLE",
                    request_id=request_id,
                    client_ip=ip,
                    tool=payload.tool,
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    latency_ms=elapsed_ms,
                )
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail={
                        "error": "UPSTREAM_LLM_UNAVAILABLE",
                        "message": "Upstream LLM backend is unavailable",
                    },
                ) from exc

            elapsed_ms = (time.perf_counter() - started) * 1000
            metrics.requests_total.labels(method="POST", endpoint=endpoint, status="200").inc()
            metrics.request_duration_seconds.labels(endpoint=endpoint).observe(elapsed_ms / 1000)
            emit_audit_event(
                audit_logger,
                event="mcp_invoke",
                decision="ALLOW",
                reason_code="OK",
                request_id=request_id,
                client_ip=ip,
                tool=payload.tool,
                status_code=200,
                latency_ms=elapsed_ms,
            )
            return {"request_id": request_id, "tool": "llm_complete", "result": data}

        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"error": "UNHANDLED_TOOL", "message": f"No handler for tool '{payload.tool}'"},
        )

    return app


app = create_app()
