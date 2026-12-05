# Security Policy

## Supported Versions

| Version | Status |
| --- | --- |
| `1.0.x` | Supported |
| `0.1.x` | End of life (upgrade to `1.0.x`) |

## Reporting a Vulnerability
Please report suspected security vulnerabilities privately via GitHub Security Advisories (`barailyanish09-ctrl/agent-firewall`) or direct maintainer contact rather than opening a public issue with exploit details.

## Operational Hardening Checklist
1. **Enable API Authentication in Production**:
   - Production hosts enable authentication by default. Configure strong random keys in `API_KEYS` (comma-separated); set `API_AUTH_ENABLED=true` explicitly on other hosts.
   - Never commit `.env` files, API keys, or `firewall.db` to version control.
2. **Configure Admin Protection**:
   - Set a distinct `ADMIN_API_KEY` to enable `POST /v1/admin/retention` (if unset, admin endpoints fail closed with HTTP `503`).
3. **Request Limits & Rate Limiting**:
   - Tune `MAX_REQUEST_BYTES` (default `65536`), `RATE_LIMIT_PER_MIN` (default `120`), and `RATE_LIMIT_MAX_CLIENTS` (default `2048`) for your expected traffic profile. New client buckets are rejected with HTTP `429` when the bounded in-memory table is full; expired buckets are reclaimed as capacity is needed.
   - Rate limits are per application process. Use a shared rate-limit store or gateway policy before scaling to multiple workers or instances.
   - Set `TRUSTED_PROXY_CIDRS` only to network ranges of reverse proxies that you operate. Forwarded client IP headers are ignored otherwise.
4. **Data Minimization & Retention**:
   - Audit logs store SHA-256 hashes (`content_hash`), character lengths, and masked/truncated previews (`LOG_PREVIEW_CHARS`, default `160`).
   - Schedule `POST /v1/admin/retention` periodically to enforce `RETENTION_DAYS` (default `30`).
5. **Defense-in-Depth**:
   - Always treat external/tool outputs as `untrusted_data` inside the LLM prompt template—never rely solely on sanitization as a substitute for privilege separation and tool confirmation.
