# Aegis MCP Gateway

[![CI / DevSecOps Pipeline](https://github.com/techkayacodes/aegis-mcp-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/techkayacodes/aegis-mcp-gateway/actions/workflows/ci.yml)

**A hardened, observable AI Agent & MCP Tool Gateway** enforcing zero-trust SSRF defense, MCP tool allowlisting, command/path-injection protection, non-root immutable containers, network-segmented reverse proxying, automated Trivy/Hadolint/SBOM CI gates, and Prometheus telemetry.

Built as a production-grade DevOps, DevSecOps, and AI Infrastructure reference architecture by **Mikael Kaya (`@techkayacodes`)**.

---

## Architecture

```text
  GitHub Actions DevSecOps Pipeline
  [ ruff + mypy --strict + pytest ] ──► [ Hadolint ] ──► [ Docker Build + Trivy Gate + CycloneDX SBOM ] ──► [ GHCR ]
                                                                           │
                                                                           ▼
┌────────┐  HTTP :8080   ┌─────────────────────────────┐  frontend net  ┌──────────────────────────────────────┐
│ Client ├──────────────►│ Nginx Unprivileged Proxy    ├───────────────►│ aegis-mcp-gateway (FastAPI, uid 10001)│
└────────┘               │ • server_tokens off         │  (no host port)│ • Constant-time X-API-Key auth       │
                         │ • blocks external /metrics  │                │ • Sliding-window rate limiter        │
                         │ • 1 MiB body cap + headers  │                │ • Zero-trust SSRF URL + redirect guard│
                         └─────────────────────────────┘                │ • MCP tool allowlist + cmd guard     │
                                                                        │ • JSON audit logs + /metrics (Prom)  │
                                                                        └──────────────────┬───────────────────┘
                                                                                           │ backend net (internal: true)
                                                                                           ▼
                                                                        ┌──────────────────────────────────────┐
                                                                        │ llm-stub (Zero-dep Python, uid 10001)│
                                                                        │ • OpenAI/Ollama-compatible backend   │
                                                                        │ • Zero direct internet egress        │
                                                                        └──────────────────────────────────────┘
```

## Security & DevSecOps Controls

| Layer | Control Implemented | Why It Matters in Production |
| :--- | :--- | :--- |
| **AI / MCP Edge** | Explicit MCP tool allowlist (`http_fetch`, `llm_complete`, `health_probe`) + shell metacharacter & path-traversal inspection | Prevents prompt-injected agents from invoking arbitrary tools or smuggling shell chains (`;`, `&&`, `$(...)`, `../`, `~user/`) |
| **SSRF Defense** | Blocks AWS/GCP/ECS/Alibaba IMDS (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`), RFC-1918, loopback, CGNAT, ULA, IPv4-mapped IPv6 (`::ffff:169.254.169.254`), decimal/hex/octal IPs, dangerous schemes (`file://`, `gopher://`), DNS rebinding mixed records, and **per-hop redirect re-validation** | Stops cloud credential theft and internal cluster pivoting through AI fetch tools |
| **Log Privacy** | Automatic URL credential & sensitive query-param redaction (`api_key`, `token`, `sig`, `user:pass@`) in JSON audit logs | Prevents secret leakage into SIEM / CloudWatch / Loki pipelines |
| **Container Hardening** | Multi-stage `python:3.12-slim` builds, non-root `uid=10001`, `read_only: true` root filesystem, `cap_drop: [ALL]`, `no-new-privileges:true`, strict `.dockerignore`, built-in `HEALTHCHECK` | Minimizes attack surface, blocks container breakout & runtime tampering |
| **Network Segmentation** | Only `nginx` publishes port `8080`; `aegis-gateway` has zero host ports; `llm-stub` sits on `internal: true` Docker network; external `/metrics` returns `403` | Enforces defense-in-depth east-west isolation |
| **Supply-Chain CI/CD** | GitHub Actions running `ruff`, `mypy --strict`, `pytest`, **Hadolint**, **Trivy** (`HIGH`/`CRITICAL` fail-build + SARIF upload), **Syft** CycloneDX SBOM artifact, and live Compose smoke tests before GHCR publish | Shifts security left and guarantees reproducible, auditable artifacts |

---

## Quickstart (Docker Compose)

```bash
git clone https://github.com/techkayacodes/aegis-mcp-gateway.git
cd aegis-mcp-gateway
docker compose up -d --build --wait
```

### Live Verification & Attack Demo

```bash
# 1. Health & Readiness checks (through hardened Nginx reverse proxy)
curl -fsS http://localhost:8080/healthz
curl -fsS http://localhost:8080/readyz

# 2. Verify Prometheus /metrics is blocked externally (returns 403)
curl -i http://localhost:8080/metrics

# 3. Verify container runs as non-root uid=10001
docker compose exec aegis-gateway id

# 4. SSRF Attack Test: AWS Cloud Metadata (blocked -> 403 CLOUD_METADATA_IP)
curl -sS -X POST http://localhost:8080/v1/tools/fetch \
  -H "Content-Type: application/json" \
  -H "X-API-Key: dev-aegis-key-change-me" \
  -d '{"url":"http://169.254.169.254/latest/meta-data/iam/security-credentials/"}' | jq .

# 5. MCP Shell-Injection Attack Test (blocked -> 403 SHELL_CHAINING)
curl -sS -X POST http://localhost:8080/v1/mcp/invoke \
  -H "Content-Type: application/json" \
  -H "X-API-Key: dev-aegis-key-change-me" \
  -d '{"tool":"llm_complete","arguments":{"prompt":"hello; cat /etc/passwd"}}' | jq .

# 6. Legitimate MCP LLM Tool Call (allowed -> 200 via internal backend network)
curl -sS -X POST http://localhost:8080/v1/mcp/invoke \
  -H "Content-Type: application/json" \
  -H "X-API-Key: dev-aegis-key-change-me" \
  -d '{"tool":"llm_complete","arguments":{"prompt":"Explain Kubernetes readiness probes."}}' | jq .
```

### Local Development & Tests

```bash
uv venv && uv pip install -e ".[dev]"
.venv/bin/ruff check src tests upstream_stub
.venv/bin/mypy src
.venv/bin/pytest -v
```

---

## Roadmap (4-Week Production Rollout)

- [x] **Week 1:** FastAPI AI/MCP gateway, zero-trust SSRF & tool-injection guards, structured JSON audit logs, adversarial `pytest` suite, multi-stage non-root Docker + network-segmented Compose + Nginx proxy, GitHub Actions DevSecOps pipeline (Hadolint + Trivy + SBOM + GHCR).
- [ ] **Week 2:** Local Kubernetes (`kind`), production manifests → Helm chart, probes, resource limits, `securityContext`, least-privilege RBAC, and default-deny `NetworkPolicy`.
- [ ] **Week 3:** Prometheus scraping, Grafana dashboard JSON, alert rules, and live failure-injection runbooks (`CrashLoopBackOff`, `OOMKilled`, `NetworkPolicy` isolation).
- [ ] **Week 4:** Modular AWS Terraform IaC (VPC, IAM, ECR, remote state) + GitOps delivery & full threat model documentation.
