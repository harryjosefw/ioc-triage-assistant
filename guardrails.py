"""Guardrails for the IOC Triage MCP server.

Every check here runs in code, before anything leaves the machine, so it works
the same whatever the AI assistant decides to do. Each function returns None
when the input is fine, or a short reason when it must be refused.

Threat model: see THREAT_MODEL.md. Each check names the threat it covers.
"""
import ipaddress
import os
import time
from collections import deque

# --- Limits (T5: oversized or malformed input) ---
MAX_IOC_LENGTH = 253          # the longest a valid domain name can be
MAX_ALERT_BYTES = 100_000     # about 100 KB of alert JSON

# --- Internal names (T1: internal data sent to outside services) ---
INTERNAL_SUFFIXES = (".local", ".internal", ".corp", ".lan", ".home.arpa")

# --- Rate limit (T4: runaway agent burning API quota) ---
RATE_LIMIT_CALLS = 10         # lookups allowed...
RATE_LIMIT_WINDOW = 60        # ...per this many seconds


def org_domains() -> tuple[str, ...]:
    """Your organisation's own domains, from ORG_DOMAINS in .env, for example
    ORG_DOMAINS=example.com,example.co.uk. Read each time so tests can set it."""
    raw = os.getenv("ORG_DOMAINS", "")
    return tuple(d.strip().lower().lstrip(".") for d in raw.split(",") if d.strip())


def check_input(value: str, max_length: int) -> str | None:
    """T5: refuse empty, oversized or control-character input."""
    if not value:
        return "empty input"
    if len(value) > max_length:
        return f"input longer than {max_length} characters"
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        return "input contains control characters"
    return None


def check_ip(ip: str) -> str | None:
    """T1: refuse private, loopback, link-local and other non-public IPs."""
    if not ipaddress.ip_address(ip).is_global:
        return "private or internal IP"
    return None


def check_domain(domain: str) -> str | None:
    """T1: refuse internal hostnames and the organisation's own domains."""
    d = domain.lower().rstrip(".")
    if d.endswith(INTERNAL_SUFFIXES):
        return "internal hostname"
    for org in org_domains():
        if d == org or d.endswith("." + org):
            return "organisation's own domain"
    return None


class RateLimiter:
    """T4: allow at most `calls` lookups in any rolling `window` seconds."""

    def __init__(self, calls: int = RATE_LIMIT_CALLS, window: float = RATE_LIMIT_WINDOW, clock=time.monotonic):
        self.calls, self.window, self.clock = calls, window, clock
        self.recent: deque[float] = deque()

    def check(self) -> str | None:
        now = self.clock()
        while self.recent and now - self.recent[0] >= self.window:
            self.recent.popleft()
        if len(self.recent) >= self.calls:
            return f"rate limit: more than {self.calls} lookups in {self.window:g} seconds"
        self.recent.append(now)
        return None
