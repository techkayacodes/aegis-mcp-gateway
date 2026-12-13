"""Zero-dependency deterministic mock LLM upstream service (OpenAI/Ollama compatible)."""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

MAX_BODY_BYTES = 65_536


class MockLLMHandler(BaseHTTPRequestHandler):
    """Minimal stdlib HTTP server simulating an internal LLM inference backend."""

    server_version = "aegis-llm-stub/0.1"

    def log_message(self, format: str, *args: Any) -> None:
        entry = {
            "timestamp": datetime.now(UTC).isoformat(),
            "service": "llm-stub",
            "client": self.client_address[0],
            "message": format % args,
        }
        print(json.dumps(entry), flush=True)

    def _send_json(self, status_code: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/healthz":
            self._send_json(HTTPStatus.OK, {"status": "ok", "service": "aegis-llm-stub"})
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

    def do_POST(self) -> None:
        if self.path != "/v1/chat/completions":
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
            return

        content_length = int(self.headers.get("Content-Length", "0"))
        if content_length <= 0 or content_length > MAX_BODY_BYTES:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_content_length"})
            return

        raw = self.rfile.read(content_length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_json"})
            return

        model = str(data.get("model", "aegis-local-stub"))
        messages = data.get("messages", [])
        last_user_msg = ""
        if isinstance(messages, list) and messages:
            last_entry = messages[-1]
            if isinstance(last_entry, dict):
                last_user_msg = str(last_entry.get("content", ""))

        self._send_json(
            HTTPStatus.OK,
            {
                "id": "chatcmpl-aegis-stub",
                "object": "chat.completion",
                "model": model,
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": (
                                "[aegis-llm-stub] Safely processed prompt "
                                f"({len(last_user_msg)} chars)."
                            ),
                        },
                        "finish_reason": "stop",
                    }
                ],
                "usage": {
                    "prompt_tokens": max(1, len(last_user_msg.split())),
                    "completion_tokens": 8,
                },
            },
        )


def main() -> None:
    host = os.environ.get("STUB_HOST", "0.0.0.0")  # noqa: S104
    port = int(os.environ.get("STUB_PORT", "8001"))
    server = ThreadingHTTPServer((host, port), MockLLMHandler)
    print(json.dumps({"event": "startup", "service": "llm-stub", "port": port}), flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
