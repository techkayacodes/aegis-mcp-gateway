# syntax=docker/dockerfile:1.7

# Stage 1: Build wheel & install runtime dependencies into isolated prefix
FROM python:3.12-slim AS builder

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /build

COPY pyproject.toml README.md ./
COPY src ./src

RUN pip install --no-cache-dir --prefix=/install .

# Stage 2: Minimal hardened non-root runtime image
FROM python:3.12-slim AS runtime

LABEL org.opencontainers.image.title="aegis-mcp-gateway" \
      org.opencontainers.image.description="Hardened, observable AI Agent & MCP Tool Gateway" \
      org.opencontainers.image.source="https://github.com/techkayacodes/aegis-mcp-gateway" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/usr/local/bin:${PATH}"

RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 --system aegis \
    && useradd --uid 10001 --gid 10001 --system --no-create-home --shell /usr/sbin/nologin aegis

WORKDIR /app

COPY --from=builder /install /usr/local

USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=2)"]

ENTRYPOINT ["uvicorn", "aegis_gateway.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
