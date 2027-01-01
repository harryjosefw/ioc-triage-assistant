# Threat model: IOC Triage MCP server

This is a MCP server that lets an AI assistant (Claude Desktop) look up IP addresses, domains and file hashes in AbuseIPDB, VirusTotal and AlienVault OTX, and pull indicators out of alert JSON. It runs on the analyst's own machine.

In scope: The two MCP tools (`enrich_ioc`, `extract_iocs`), the data passed to them, the calls they make to the three threat intel services, and the log file.

Out of scope: the security of the AI model itself and of the three services.

## What we're protecting

| Asset | Why it matters |
| --- | --- |
| Internal network details (private IPs, hostnames, the organisation's own domains) | Sending them to third parties maps the network for anyone who can see those services' data |
| API keys for the three services | Stolen keys can be abused or exhausted, and some are tied to a personal account |
| API quota | Free tiers allow a few hundred lookups a day; a runaway agent can use it all |
| The analyst's verdict | If injected text steers the AI, a real threat could be marked benign |
| The audit trail | Without a log of tool calls, misuse can't be detected or investigated |

## Trust boundaries

```
 Analyst ──> Claude Desktop (AI) ──MCP──> mcp_server.py ──HTTPS──> AbuseIPDB / VirusTotal / OTX
               ▲ untrusted: alert text           │ guardrails run here          │ untrusted: results
               │ can contain injected            ▼                              ▼ written by third parties
               └──────────────────────── logs/mcp_tool_calls.jsonl <────────────┘
```

Two things cross into the system from outside and must be treated as untrusted:
**alert content** (an attacker can write text into an alert) and **threat intel
results** (anyone can name a pulse or tag a file on those services).

## Threats and controls

| ID | Threat | OWASP LLM | Control | Status | Residual risk |
| --- | --- | --- | --- | --- | --- |
| T1 | The agent sends internal IPs, hostnames or the organisation's own domains to outside services | LLM02, LLM06 | Private IPs, internal suffixes and `ORG_DOMAINS` refused in code before any lookup | Done (own domains added in Project 3) | Internal names that don't match a suffix or listed domain would still be sent |
| T2 | Instructions hidden in alert text or threat intel results steer the AI's verdict | LLM01 | Server instructions and every result mark third-party data as untrusted; tested with a planted injection in Project 1 | Partly mitigated | The AI assistant will still read the text and decide what to do so a clever injection could still sway it. The analyst must review the verdict and evidence before acting |
| T3 | API keys leak | LLM02 | Keys only in `.env`, which `.gitignore` excludes; never returned in tool results | Done | API keys can be stolen on local device or through 3rd party account. Additionally, .env is plain text, so anyone or any malware with access to the laptop can read the keys, and a breach at a provider could expose them too. Keys are free-tier, so damage is limited, and they can be revoked and replaced. |
| T4 | A runaway or manipulated agent makes hundreds of lookups, burning quota | LLM10 | Rate limit: 20 lookups per rolling minute; refused lookups don't count | Done (Project 3) | 20 a minute is up to 28,800 a day, far above the free tiers (VirusTotal about 500 a day). The limit stops a burst, but a sustained loop could still exhaust the daily quota. A daily cap would close this. |
| T5 | Oversized or malformed input crashes the server or is passed on to the services | LLM05 | Length limits (253 characters per indicator, about 100 KB per alert), control characters refused, strict indicator formats | Done (alert size limit added in Project 3) | Low |
| T6 | Misuse goes unnoticed | — | Every tool call logged with status and reason; Sigma rules in ai-detection-rules alert on leaks, refusals and floods | Done | Logs are local only; a real deployment would forward them to a SIEM |
| T7 | The agent is given more power than it needs | LLM06 | Only two tools, both read-only lookups; no tool can change, send or delete anything | Done by design | Read write would not be advised to block against firewall. A tool that can block an IP would let an injected instruction cause real harm, such as blocking a legitimate service. Any such tool would need human approval before it runs. |

## How the controls are tested

`python -m pytest -v` runs `tests/test_guardrails.py`: 25 tests covering T1, T4,
T5 and T6, with the threat intel lookups replaced by a fake so no keys or network
are needed. Before Project 3, 6 of them failed; after it, all 25 pass.

## Review

Review this model whenever a tool is added or changed. Last reviewed: *date*.
