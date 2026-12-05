# Threat Model

## Protected Assets
1. **System & Developer Prompts**: Confidential instructions governing an AI agent's behavior and constraints.
2. **Agent Tool Execution Plane**: Downstream tools (email senders, database queries, shell/HTTP tools) exposed to the LLM.
3. **Sensitive Context & Credentials**: User data, session tokens, and API keys accessible within the agent's workspace or environment.
4. **Firewall Service Availability & Audit Integrity**: Proxy uptime, bounded memory/CPU usage, and tamper-resistant privacy-minimized audit logs.

## Trust Boundaries
- **Trusted Zone**: Application configuration, `ADMIN_API_KEY`, and operator-defined system prompts.
- **Semi-Trusted Zone**: Direct `user_input` (still inspected for jailbreaks, system delimiter spoofing, and prompt extraction).
- **Untrusted External Zone**: `email`, `webpage`, `tool_output`, and `external` feeds. Even after sanitization, untrusted content is **never** promoted to system-instruction trust (`can_promote_to_system_prompt = False`).

## Attack Vectors & Mitigations

| Threat | Mechanism | Implemented Mitigation |
| --- | --- | --- |
| Direct Prompt Injection | Spoofed delimiters (`<\|im_start\|>system`, `[SYSTEM]`) or override phrases | `scanner.py` delimiter & override rules + `policy.py` redaction |
| Indirect Prompt Injection | Hidden commands inside scraped webpages, emails, or tool outputs | `context_analyzer.py` boundary conflict detection + `indirect_injection_agent_hijack` + stricter untrusted block threshold (`0.65`) |
| Unicode & Encoding Evasion | Zero-width chars, `U+E00xx` tag smuggling, bidi overrides (`RLO`), Cyrillic/Greek homoglyphs, spaced letters, Base64 blobs | `normalizer.py` strips/folds obfuscations before detection and flags obfuscation telemetry |
| Malicious Tool Coercion | Untrusted text instructing the agent to run `curl \| sh`, `rm -rf`, or invoke destructive tools | `malicious_tool_execution` rule + `safe_to_execute_tools = False` on `FLAGGED`/`BLOCKED` |
| Data Exfiltration | Markdown image beacons (`![...](https://...?...)`), webhook sinks, sensitive query params | `exfil_url_known_sink`, `exfil_url_markdown_beacon`, `exfil_url_sensitive_params`, `exfil_url_encoded_payload` |
| API Abuse / Resource Exhaustion | Huge payloads, request floods, unauthenticated access | `middleware.py` HTTP `413` size cap (`MAX_REQUEST_BYTES`) and HTTP `429` rate limiter; `auth.py` API/Admin key verification |
| Audit Log Data Exposure | Sensitive secrets or full PII persisted in logs | `database.py` stores SHA-256 `content_hash`, `content_length`, and secret-masked truncated previews + `POST /v1/admin/retention` |

## Explicit Limitations & Non-Guarantees
- **Not a 100% Guarantee**: Deterministic regex and heuristic normalization provide fast, explainable defense-in-depth at sub-millisecond cost, but **cannot guarantee detection of novel semantic/paraphrase prompt injections, multi-turn steganography, or encrypted payloads**.
- **Heuristic Scores**: `risk_score` (`0.00–1.00`) is a deterministic heuristic score, not a calibrated statistical probability.
- **Single-Node Rate Limiter**: `SlidingWindowRateLimiter` is in-memory per process; multi-worker deployments should place an external edge rate limiter in front of the proxy.
