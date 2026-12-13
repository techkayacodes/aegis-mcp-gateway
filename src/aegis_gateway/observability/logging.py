"""Structured JSON security audit logger for SIEM / Loki ingestion."""

from __future__ import annotations

import json
import logging
import sys
from datetime import UTC, datetime
from typing import Any


class JsonAuditFormatter(logging.Formatter):
    """Formats every log record as a single-line JSON document."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        audit_fields = getattr(record, "audit_fields", None)
        if isinstance(audit_fields, dict):
            payload.update(audit_fields)
        return json.dumps(payload, default=str, separators=(",", ":"))


def configure_audit_logger(level: str = "INFO") -> logging.Logger:
    """Configure and return the gateway JSON audit logger."""
    logger = logging.getLogger("aegis.audit")
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    logger.propagate = False

    if not logger.handlers:
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(JsonAuditFormatter())
        logger.addHandler(handler)
    return logger


def emit_audit_event(
    logger: logging.Logger,
    *,
    event: str,
    decision: str,
    request_id: str,
    client_ip: str,
    reason_code: str = "OK",
    tool: str | None = None,
    redacted_target: str | None = None,
    status_code: int | None = None,
    latency_ms: float | None = None,
) -> None:
    """Emit a structured JSON security audit log entry."""
    fields: dict[str, Any] = {
        "event": event,
        "decision": decision,
        "reason_code": reason_code,
        "request_id": request_id,
        "client_ip": client_ip,
    }
    if tool is not None:
        fields["tool"] = tool
    if redacted_target is not None:
        fields["target"] = redacted_target
    if status_code is not None:
        fields["status_code"] = status_code
    if latency_ms is not None:
        fields["latency_ms"] = round(latency_ms, 2)

    level = logging.WARNING if decision in {"DENY", "RATE_LIMITED"} else logging.INFO
    logger.log(level, f"{event}:{decision}:{reason_code}", extra={"audit_fields": fields})
