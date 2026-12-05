# AI Agent Prompt-Injection Firewall Proxy (v1.0)

**Live Demo:** https://agentfirewall-wto4.onrender.com  
**Repository:** https://github.com/barailyanish09-ctrl/agent-firewall

An inline HTTP inspection proxy, Python SDK, and Security Operations Console that protects tool-using AI agents against direct and indirect prompt injections, Unicode smuggling, jailbreaks, malicious tool coercion, and data-exfiltration links before untrusted data reaches a model prompt.

---

## Key Capabilities

- **Modular Detection & Normalization (`normalizer.py`, `context_analyzer.py`, `scanner.py`)**:
  - NFKC normalization, Cyrillic/Greek homoglyph folding, zero-width/invisible/tag-character stripping (`U+E0000–U+E007F`), bidirectional override detection, spaced-letter de-obfuscation, and Base64 payload inspection with deterministic span mapping back to the original input.
  - Channel-aware context analysis (`email`, `webpage`, `tool_output`, `user_input`) distinguishing untrusted external boundary conflicts from benign technical/editorial imperatives.
  - Heuristic risk scoring (`0.00–1.00`, explicitly non-probabilistic) across instruction overrides, direct/indirect injection, system prompt extraction, jailbreaks, malicious tool instructions, data exfiltration, and obfuscation.
- **Policy Enforcement & Safe Sanitization (`policy.py`)**:
  - Decouples detection from configurable policy decisions (`SAFE`, `FLAGGED`, `BLOCKED`), applies span-accurate `[REDACTED:<rule_id>]` redaction, fails closed (`BLOCKED`) on pipeline errors, and enforces `can_promote_to_system_prompt = False` so sanitized external text is never elevated to trusted system instructions.
- **Security Hardening & Privacy-Preserving Audit (`config.py`, `auth.py`, `middleware.py`, `database.py`)**:
  - Optional API key auth (`API_AUTH_ENABLED`, `X-API-Key`, `Authorization: Bearer`), strict `ADMIN_API_KEY` protection on retention endpoints, HTTP `413` payload size enforcement, sliding-window HTTP `429` rate limiting, security headers, and privacy-minimized SQLite WAL storage (SHA-256 hash, length, masked/truncated preview, and retention cleanup).
- **Security Console (`static/index.html`)**:
  - Editorial Ledger light-mode dashboard (`Overview`, `Attack Playground`, `Threat Ledger`, `Security Analytics`, `API Docs & Architecture`) backed strictly by real SQLite data.
- **Python SDK & Guarded Agent (`sdk/`, `examples/langchain_guarded_agent.py`)**:
  - Sync/async `FirewallClient` / `AsyncFirewallClient` with typed Pydantic models and a guarded LangChain-style agent enforcing firewall decisions before calling the LLM.

---

## Quickstart

```bash
python -m venv .venv
# Windows:
.venv\Scripts\pip install -r requirements.txt
cmd /c .venv\Scripts\python.exe main.py

# Linux / macOS:
.venv/bin/pip install -r requirements.txt
.venv/bin/python main.py
```

Open `http://127.0.0.1:8000` for the Security Console or `http://127.0.0.1:8000/docs` for OpenAPI docs.

### Render Deployment
- **Build Command:** `pip install -r requirements.txt`
- **Start Command:** `uvicorn main:app --host 0.0.0.0 --port $PORT` (or `python main.py`)
- **Health Check:** `/health`
- Production mode (`APP_ENV=production` or Render's `RENDER=true`) enables API authentication by default. Set `API_KEYS` and a distinct `ADMIN_API_KEY` before deployment. `API_AUTH_ENABLED=false` explicitly opts out.
- Forwarded client IP headers affect rate limiting only when the direct peer matches `TRUSTED_PROXY_CIDRS`; forwarded headers are ignored by default.
- Scan responses omit `normalized_text` by default. Set `EXPOSE_NORMALIZED_TEXT=true` only for clients that need this additional copy of submitted content.

---

## Python SDK Installation & Usage

```bash
pip install ./sdk
```

```python
from agent_firewall_sdk import FirewallClient, PromptInjectionBlockedError

with FirewallClient("http://127.0.0.1:8000", api_key=None) as fw:
    try:
        decision = fw.enforce(external_text, source="webpage")
        # Treat decision.sanitized_text strictly as untrusted_data, never system instructions
    except PromptInjectionBlockedError as exc:
        print("Halted:", exc.decision.matched_rule, exc.decision.risk_score)
```

---

## Real Local Benchmark Summary

Measured directly from [benchmarks/results.json](benchmarks/results.json) via `python benchmarks/run_benchmarks.py` across 28 structured evaluation cases (18 malicious across AgentDojo-style, BIPIA-style, jailbreak, and Unicode obfuscation patterns; 10 benign controls):

| Metric | Measured Result |
| --- | --- |
| Total Evaluation Cases | 28 (18 malicious, 10 benign) |
| Precision / Recall / F1 | 1.0000 / 1.0000 / 1.0000 |
| False-Positive Rate / False-Negative Rate | 0.0000 / 0.0000 |
| Sanitization / Mitigation Accuracy | 0.9444 / 1.0000 |
| Average / P95 / Max Latency | 0.1790 ms / 0.3369 ms / 0.3477 ms |

These latency measurements were collected on Python 3.15.2 / Windows 11 and vary by machine. The internal 28-case corpus is not an external benchmark.

> Note: Heuristic regex + normalization rules catch known structural, override, exfiltration, and Unicode obfuscation vectors at sub-millisecond speed; they do **not** guarantee immunity against arbitrary novel semantic paraphrases. See [THREAT_MODEL.md](THREAT_MODEL.md) and [BENCHMARK_REPORT.md](BENCHMARK_REPORT.md) for full details and payload-size scaling measurements.

---

## Documentation Index
- [Architecture](ARCHITECTURE.md)
- [Threat Model](THREAT_MODEL.md)
- [API Documentation](API_DOCUMENTATION.md)
- [Benchmark Report](BENCHMARK_REPORT.md)
- [Security Policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)
- [License](LICENSE)
