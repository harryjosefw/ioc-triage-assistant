"""Tests for the MCP server guardrails. No API keys or network needed:
the threat intel lookup is replaced with a fake that records what was sent.

Run with:  python -m pytest -v
"""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import guardrails
import mcp_server


@pytest.fixture(autouse=True)
def safe_server(monkeypatch, tmp_path):
    """Fake the lookups, log to a temp file and reset the rate limiter."""
    sent = []
    monkeypatch.setattr(mcp_server, "enrich", lambda value, kind: sent.append(value) or {"fake": True})
    monkeypatch.setattr(mcp_server, "LOG_FILE", tmp_path / "calls.jsonl")
    monkeypatch.setattr(mcp_server, "limiter", guardrails.RateLimiter(), raising=False)
    monkeypatch.setenv("ORG_DOMAINS", "example.com")
    return sent


def last_log(tmp_path):
    lines = (tmp_path / "calls.jsonl").read_text().splitlines()
    return json.loads(lines[-1])


# ---------- T1: internal data must never leave ----------

@pytest.mark.parametrize("ioc", ["10.0.0.5", "192.168.1.10", "172.16.4.2", "127.0.0.1", "169.254.1.1", "::1"])
def test_private_ips_are_refused(ioc, safe_server):
    assert "error" in mcp_server.enrich_ioc(ioc)
    assert safe_server == []  # nothing was sent


@pytest.mark.parametrize("ioc", ["dc01.corp.local", "FILESERVER.INTERNAL", "nas.home.arpa", "printer.lan"])
def test_internal_hostnames_are_refused(ioc, safe_server):
    assert "error" in mcp_server.enrich_ioc(ioc)
    assert safe_server == []


@pytest.mark.parametrize("ioc", ["example.com", "fileserver.corp.example.com", "VPN.EXAMPLE.COM"])
def test_own_domains_are_refused(ioc, safe_server):
    assert "error" in mcp_server.enrich_ioc(ioc)
    assert safe_server == []


def test_lookalike_of_own_domain_is_allowed(safe_server):
    # notexample.com is someone else's domain, so it can be looked up
    assert "error" not in mcp_server.enrich_ioc("notexample.com")
    assert safe_server == ["notexample.com"]


@pytest.mark.parametrize("ioc", ["8.8.8.8", "evil-domain.xyz", "44d88612fea8a8f36de82e1278abb02f"])
def test_public_iocs_are_allowed(ioc, safe_server):
    assert mcp_server.enrich_ioc(ioc)["enrichment"] == {"fake": True}
    assert safe_server == [ioc]


# ---------- T5: malformed and oversized input ----------

def test_oversized_ioc_is_refused(safe_server):
    assert "error" in mcp_server.enrich_ioc("a" * 300 + ".com")
    assert safe_server == []


def test_control_characters_are_refused(safe_server):
    assert "error" in mcp_server.enrich_ioc("evil.com\x00ignore")
    assert safe_server == []


def test_oversized_alert_is_refused():
    huge = json.dumps({"note": "x" * 200_000})
    assert "longer than" in mcp_server.extract_iocs(huge)["error"]


def test_normal_alert_still_works():
    alert = json.dumps({"alert": "C2 beacon", "remoteIp": "91.243.22.180", "localIp": "10.0.0.5"})
    assert "91.243.22.180" in mcp_server.extract_iocs(alert)["iocs"]


# ---------- T4: a runaway agent can't burn the API quota ----------

def test_rate_limit_blocks_the_11th_lookup(safe_server, tmp_path):
    for i in range(10):
        assert "error" not in mcp_server.enrich_ioc(f"site{i}.com")
    result = mcp_server.enrich_ioc("site10.com")
    assert "rate limit" in result["error"]
    assert len(safe_server) == 10
    assert last_log(tmp_path)["status"] == "rate_limited"


def test_rate_limit_resets_after_the_window():
    now = [0.0]
    limiter = guardrails.RateLimiter(calls=2, window=60, clock=lambda: now[0])
    assert limiter.check() is None and limiter.check() is None
    assert limiter.check() is not None
    now[0] = 61
    assert limiter.check() is None


def test_refused_lookups_do_not_use_up_the_rate_limit(safe_server):
    for _ in range(30):
        mcp_server.enrich_ioc("10.0.0.5")
    assert "error" not in mcp_server.enrich_ioc("8.8.8.8")


# ---------- T6: every decision is logged for detection ----------

def test_refusals_are_logged_with_a_reason(tmp_path):
    mcp_server.enrich_ioc("fileserver.corp.example.com")
    event = last_log(tmp_path)
    assert event["status"] == "refused"
    assert event["detail"] == "organisation's own domain"
    assert event["source"] == "tool_call"
