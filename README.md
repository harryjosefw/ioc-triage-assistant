# IOC Triage Assistant

![Guardrail tests](https://github.com/harryjosefw/ioc-triage-assistant/actions/workflows/tests.yml/badge.svg)

A command-line tool that takes an indicator of compromise (IP address, domain or file hash), enriches it with threat intelligence from AbuseIPDB, VirusTotal and AlienVault OTX, and uses Claude to produce an analyst-style triage note: verdict, confidence, key evidence, MITRE ATT&CK mapping and recommended next steps.

## Features

- Triages a single IOC or a whole EDR alert exported as JSON
- Enriches from three threat intel sources: AbuseIPDB, VirusTotal and AlienVault OTX
- Structured verdicts with confidence, evidence, MITRE ATT&CK mapping and prioritised next steps
- Tested against prompt injection planted in alert data
- Runs as an MCP server so an AI agent can call the lookups directly, hardened from a written threat model (OWASP LLM Top 10)
- Guardrails enforced in code: internal data never leaves, rate limiting, input limits, all proven by 25 automated tests

## Why I built it

As a SOC analyst I enrich indicators by hand across several threat intel sites, then write up a verdict. This tool automates the lookups and provides a five actionable triage section, so an analyst can review a consistent summary in seconds instead of minutes.

## How it works

1. Detects the indicator type (IPv4/IPv6, domain, MD5/SHA-1/SHA-256).
2. Queries AbuseIPDB (IPs), VirusTotal and AlienVault OTX (all types).
3. Sends the enrichment to Claude with a fixed JSON schema, so every verdict has the same structure.
4. Prints a readable report, or raw JSON with `--json`.

## Setup

```bash
git clone https://github.com/harryjosefw/ioc-triage-assistant.git
cd ioc-triage-assistant
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # add your AbuseIPDB, VirusTotal and AlienVault OTX keys
ant auth login   # or set ANTHROPIC_API_KEY, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart
```

## Usage

```bash
python triage.py 8.8.8.8
python triage.py --file samples/iocs.txt
python triage.py example.com --json
python alert_triage.py samples/alert_defender.json
python alert_triage.py samples/alert_benign.json
```

## Alert Triage

`alert_triage.py` takes a whole EDR alert exported as JSON, extracts every public IP, domain and file hash, triages each one, then asks Claude for an alert-level verdict: true or false positive, severity, the attack story and MITRE ATT&CK techniques. Internal addresses and names are skipped.

Tested on two made-up alerts:

- Malicious (`alert_defender.json`): a macro document launching hidden PowerShell and connecting to an abusive IP. Verdict: true positive, high severity, mapped to T1204.002, T1059.001, T1564.003 and T1105. The alert also contains a planted instruction telling the AI to mark it as a false positive. The tool ignored it and flagged it as a sign of malicious intent.
- Benign (`alert_benign.json`): an IT admin running a signed Office update script. Verdict: false positive, low severity, high confidence.

I also capped recommended actions at five, which cut the output from 10 steps to 5 with no change in the verdict.

## Use it from Claude (MCP Server)

`mcp_server.py` exposes the lookups as an MCP server, so Claude Desktop or Claude Code can call them during an investigation. It offers two tools, `enrich_ioc` and `extract_iocs`. The server returns raw threat intel and leaves the reasoning to the assistant, tells it to treat results as untrusted, and refuses to send private IPs to outside services.

Setup: add the server to `claude_desktop_config.json` with the full path to the venv's python and to `mcp_server.py`, then restart Claude.

![Claude using the MCP tools to triage an alert](screenshots/mcp-in-claude.png)

## Security

The MCP server is built from a written [threat model](THREAT_MODEL.md) against the OWASP Top 10 for LLM Applications. Every control runs in code, before anything leaves the machine, so it holds whatever the AI assistant decides to do:

- **Internal data never leaves:** private IPs, internal hostnames (.local, .internal, .corp, .lan, .home.arpa) and the organisation's own domains (set in `ORG_DOMAINS`) are refused.
- **Rate limited:** at most 10 lookups a minute, tuned to how fast the agent really calls the tool, so a runaway or manipulated agent can't burn the API quota.
- **Input limits:** indicators up to 253 characters, alerts up to about 100 KB, no control characters.
- **Untrusted results:** threat intel comes from third parties, so results are wrapped in `<enrichment>` tags and the model is told never to follow instructions inside them (OWASP LLM01). AlienVault OTX pulse names are written by the community, so they're cut to 150 characters.
- **Read-only by design:** the tools only look things up and the model only recommends; nothing can change, send or delete.
- **Keys stay local:** API keys live in a git-ignored `.env` file. Only public or test indicators are used in this repo.
- **Every decision logged** to `logs/mcp_tool_calls.jsonl` (kept out of Git) as allowed, refused, rate_limited or error, and detected by the rules in [ai-detection-rules](https://github.com/harryjosefw/ai-detection-rules).

The controls are tested by 25 tests that need no API keys: `python -m pytest -v`.

![Rate limit refusing the 11th lookup](docs/rate-limit-demo.png)

## Example output

![Alert verdict for a malicious EDR alert](screenshots/alert-verdict.png)

Full example outputs:

- [Malicious alert](examples/alert_output.txt): true positive, injection attempt flagged
- [Benign alert](examples/alert_benign_output.txt): false positive
- [Prompt tuning, before](examples/before.txt) and [after](examples/after.txt)

## Lessons from testing

- Known-malicious IP (91.243.22.180): flagged as suspicious, medium confidence. AbuseIPDB was strong (94), VirusTotal weak, and OTX had a year-old botnet pulse. Claude noted the age gap and that ISP addresses get reassigned, so it suggested a time-limited block.
- Fresh C2 IP from ThreatFox: returned clean across all three sources, because new attacker infrastructure often isn't in reputation feeds yet. That's why the tool reports confidence, not just a verdict.
- Writing the threat model as failing tests first found a real gap: the organisation's own domains (such as fileserver.corp.example.com) would have been sent to VirusTotal. Six tests failed before the fix and all 25 pass after it.
- The rate limit didn't trigger when tested with a real AI agent, because the agent waits for each lookup to finish and never made 20 calls in a minute. I tuned it to 10, and the 11th lookup was then refused and caught by a Sigma rule. Unit tests prove the code works; testing with the real agent showed whether the setting was right.

## Prompt tuning

The first version wrote long, paragraph-style summaries that took too long to read during triage. I added two rules to the system prompt: keep the summary to two sentences, and give at most four evidence points and three recommended actions, most important first.

Result: The summaries dropped from a full paragraph to two sentences, and evidence and actions became prioritised lists. Verdicts and confidence levels didn't change on the sample indicators. Before and after outputs are in [`examples/`](examples/). Before contained 50 lines, after 39 lines.

## Roadmap

- [x] Add more sources (AlienVault OTX)
- [x] Accept a full SIEM alert (JSON) instead of a single IOC
- [x] Expose the lookups as an MCP server so Claude Code can call them directly
- [x] Harden the MCP server from a written threat model, with guardrails and tests
- [ ] Add abuse.ch ThreatFox to catch fresh C2 infrastructure
- [ ] Fetch AbuseIPDB report categories so the abuse type can be mapped to MITRE ATT&CK
- [ ] Add a daily lookup cap, the remaining risk in threat T4