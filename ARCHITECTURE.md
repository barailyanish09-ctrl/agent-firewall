# Architecture Overview

Agent Firewall v1.0 is structured as an incremental modular monolith built with FastAPI and SQLite, designed for low-latency inline inspection and clean separation of concerns.

## Request & Inspection Flow

```text
Client / Agent
   │
   ▼
[middleware.py]  SecurityMiddleware
   │  ├─ Enforces MAX_REQUEST_BYTES (HTTP 413)
   │  ├─ Enforces sliding-window RATE_LIMIT_PER_MIN on /v1/* (HTTP 429)
   │  └─ Injects X-Content-Type-Options, X-Frame-Options, Referrer-Policy, CSP
   ▼
[auth.py]        require_api_key / require_admin_key
   │  └─ Constant-time HMAC comparison for X-API-Key / Bearer tokens
   ▼
[main.py]        POST /v1/scan
   │
   ▼
[policy.py]      evaluate_and_enforce()
   ├─► [normalizer.py]       NFKC, homoglyphs, zero-width/bidi/tag strip, Base64, span map
   ├─► [context_analyzer.py] Channel trust tier & benign technical prose analysis
   ├─► [scanner.py]          Pre-compiled rules & heuristic scoring (0.00–1.00)
   └─► Span-accurate [REDACTED:<rule_id>] sanitization & fail-safe error handling
   │
   ▼
[database.py]    ScanRepository (SQLite WAL)
   │  └─ Stores SHA-256 content_hash, length, channel, redacted/truncated preview
   ▼
JSON ScanResponse  (verdict, decision, risk_score, matched_rules, sanitized_text, trust_tier)
```

## Module Responsibilities

| Module | Responsibility |
| --- | --- |
| `config.py` | Loads typed `Settings` from environment variables. API auth defaults on in production (`APP_ENV=production` or `RENDER=true`) and off for local demo use; normalized scan text is hidden unless explicitly enabled. |
| `auth.py` | FastAPI dependencies enforcing API key auth and strict admin key auth on retention endpoints; the admin key is not implicitly a general API key. |
| `middleware.py` | Pure ASGI middleware for request-size checks, bounded per-process sliding-window rate limiting, security headers, and stack-trace-free JSON error handlers. Forwarded IPs are trusted only from configured proxy CIDRs. `RATE_LIMIT_MAX_CLIENTS` caps tracked client buckets; multiple workers or instances need a shared limiter for a global quota. |
| `normalizer.py` | Deterministic Unicode normalization, homoglyph/invisible/bidi/tag detection, Base64 segment decoding, and character span mapping back to raw input offsets. |
| `context_analyzer.py` | Canonicalizes channels (`email`, `webpage`, `tool_output`, `user_input`, `external`), assigns trust tiers, detects agent-addressing boundary conflicts, and suppresses benign technical phrasing false positives. |
| `scanner.py` | Pre-compiled regex rules + obfuscation heuristics producing explainable heuristic risk scores (`score_type="heuristic"`), categories, and original-input matched spans. |
| `policy.py` | Separates detection from policy decisions (`SAFE`, `FLAGGED`, `BLOCKED`), enforces channel-aware thresholds, redacts matched spans, blocks on pipeline failures, and fixes `can_promote_to_system_prompt = False`. |
| `database.py` | `ScanRepository` over SQLite with WAL mode, `busy_timeout=5000`, `CHECK` constraints, indexes, SHA-256 content hashing, secret masking in previews, analytics queries, and retention purging. Structured as a repository class to enable future PostgreSQL migration without changing callers. |
| `main.py` | `create_app()` FastAPI factory exposing `/`, `/health`, `/v1/scan`, `/v1/logs`, `/v1/analytics`, and `/v1/admin/retention`. |
| `static/index.html` | Light-mode Editorial Ledger Security Console (Tailwind CSS CDN, zero build step). |
| `sdk/agent_firewall_sdk/` | Installable Python client package (`FirewallClient`, `AsyncFirewallClient`, typed Pydantic models, policy helpers, and structured exceptions). |
