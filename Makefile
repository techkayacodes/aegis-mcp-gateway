.PHONY: lint test up down smoke security-demo

lint:
	.venv/bin/ruff check src tests upstream_stub
	.venv/bin/ruff format --check src tests upstream_stub
	.venv/bin/mypy src

test:
	.venv/bin/pytest -v

up:
	docker compose up -d --build --wait

down:
	docker compose down -v --remove-orphans

smoke:
	curl -fsS http://127.0.0.1:8080/healthz && echo ""
	curl -fsS http://127.0.0.1:8080/readyz && echo ""
	test "$$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/metrics)" = "403"
	docker compose exec -T aegis-gateway id | grep -q "uid=10001"
	@echo "ALL SMOKE CHECKS PASSED"

security-demo:
	@echo "--- 1. SSRF Cloud Metadata Attack (expect 403) ---"
	curl -sS -w "\nHTTP %{http_code}\n" -X POST http://127.0.0.1:8080/v1/tools/fetch \
		-H "Content-Type: application/json" \
		-H "X-API-Key: dev-aegis-key-change-me" \
		-d '{"url":"http://169.254.169.254/latest/meta-data/"}'
	@echo "--- 2. MCP Shell-Injection Attack (expect 403) ---"
	curl -sS -w "\nHTTP %{http_code}\n" -X POST http://127.0.0.1:8080/v1/mcp/invoke \
		-H "Content-Type: application/json" \
		-H "X-API-Key: dev-aegis-key-change-me" \
		-d '{"tool":"llm_complete","arguments":{"prompt":"hi; cat /etc/passwd"}}'
	@echo "--- 3. Valid MCP LLM Invoke (expect 200) ---"
	curl -sS -w "\nHTTP %{http_code}\n" -X POST http://127.0.0.1:8080/v1/mcp/invoke \
		-H "Content-Type: application/json" \
		-H "X-API-Key: dev-aegis-key-change-me" \
		-d '{"tool":"llm_complete","arguments":{"prompt":"Explain Kubernetes readiness probes."}}'
