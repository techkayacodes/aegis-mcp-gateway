# syntax=docker/dockerfile:1.7

FROM python:3.12-slim AS runtime

LABEL org.opencontainers.image.title="aegis-llm-stub" \
      org.opencontainers.image.description="Zero-dependency deterministic LLM upstream stub" \
      org.opencontainers.image.source="https://github.com/techkayacodes/aegis-mcp-gateway"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 --system aegis \
    && useradd --uid 10001 --gid 10001 --system --no-create-home --shell /usr/sbin/nologin aegis

WORKDIR /app

COPY --chown=10001:10001 app.py /app/app.py

USER 10001:10001

EXPOSE 8001

HEALTHCHECK --interval=15s --timeout=3s --start-period=3s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8001/healthz', timeout=2)"]

ENTRYPOINT ["python", "/app/app.py"]
