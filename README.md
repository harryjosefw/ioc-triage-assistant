# IOC Triage Assistant

A command-line tool that takes an indicator of compromise (IP address, domain or file hash), enriches it with threat intelligence from AbuseIPDB and VirusTotal, and uses Claude to produce an analyst-style triage note: verdict, confidence, key evidence, MITRE ATT&CK mapping and recommended next steps.

## Why I built it

As a SOC analyst I enrich indicators by hand across several threat intel sites, then write up a verdict. This tool automates the lookups and drafts the triage note, so an analyst can review a consistent summary in seconds instead of minutes.

## How it works

1. Detects the indicator type (IPv4/IPv6, domain, MD5/SHA-1/SHA-256).
2. Queries AbuseIPDB (IPs) and VirusTotal (all types).
3. Sends the enrichment to Claude with a fixed JSON schema, so every verdict has the same structure.
4. Prints a readable report, or raw JSON with `--json`.

## Security design

- API keys live in a local `.env` file that is git-ignored.
- Threat intel results come from third parties and are treated as untrusted: they are wrapped in `<enrichment>` tags and the model is told never to follow instructions inside them (a prompt injection defence, OWASP LLM01).
- The model only produces a recommendation; it takes no actions.
- Only public or test indicators are used in this repo.

## Setup

```bash
git clone https://github.com/harrywren86/ioc-triage-assistant.git
cd ioc-triage-assistant
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # add your AbuseIPDB and VirusTotal keys
ant auth login   # or set ANTHROPIC_API_KEY, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart
```

## Usage

```bash
python triage.py 8.8.8.8
python triage.py --file samples/iocs.txt
python triage.py example.com --json
```

## Example output

(Add a screenshot or paste an example run here.)

## Roadmap

- [ ] Add more sources (AlienVault OTX, URLhaus)
- [ ] Accept a full SIEM alert (JSON) instead of a single IOC
- [ ] Expose the lookups as an MCP server so Claude Code can call them directly


## Prompt tuning

The first version wrote long, paragraph-style summaries that took too long to read during triage. I added two rules to the system prompt: keep the summary to two sentences, and give at most four evidence points and three recommended actions, most important first.

Result: The summaries dropped from a full paragraph to two sentences, and evidence and actions became prioritised lists. Verdicts and confidence levels didn't change on the sample indicators. Before and after outputs are in [`examples/`](examples/). Before contained 50 lines, after 39 lines.