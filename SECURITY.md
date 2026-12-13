# Security Policy

## Threat Model & Defensive Scope

`aegis-mcp-gateway` is designed as a defensive boundary between untrusted AI/MCP agent tool calls and sensitive internal/cloud infrastructure:

- **SSRF & Metadata Isolation:** Denies private/reserved CIDR ranges, cloud metadata endpoints (`169.254.169.254`, `169.254.170.2`, `100.100.100.200`, `fd00:ec2::254`, `metadata.google.internal`), obfuscated IP encodings, IPv4-mapped IPv6 bypasses, dangerous URI schemes, DNS-rebinding mixed records, and redirect hops to disallowed targets.
- **MCP Tool Governance:** Enforces an explicit tool allowlist and inspects arguments for shell-injection metacharacters and path-traversal patterns.
- **Container Least Privilege:** Non-root execution (`uid=10001`), read-only root filesystems, `cap_drop: [ALL]`, `no-new-privileges:true`, and segmented Docker networks.
- **Automated Supply-Chain Scanning:** Every PR and push to `main` is scanned by Hadolint and Trivy (failing on fixable `HIGH`/`CRITICAL` CVEs) and produces a CycloneDX SBOM.

## Reporting a Vulnerability

If you discover a security bypass or vulnerability, please open a private GitHub Security Advisory on `techkayacodes/aegis-mcp-gateway` or email `kayaswork@gmail.com`.
