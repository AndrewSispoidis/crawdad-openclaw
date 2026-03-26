"""Crawdad threat intelligence skill for OpenClaw.

Live AI agent threat feed — updated every 4 hours from 10 security sources.
No API key required — the threat feed is public.

Commands:
    threats latest     — Show 5 most recent threats
    threats critical   — Show critical threats only
    threats type <t>   — Filter by type (prompt-injection, supply-chain, etc.)
    threats stats      — Show threat statistics
"""

from __future__ import annotations

import json
import sys
from typing import Optional

try:
    import httpx
except ImportError:
    import urllib.request

    class _MinimalClient:
        def get(self, url: str, **kw) -> "_MinimalResponse":
            req = urllib.request.Request(url)
            resp = urllib.request.urlopen(req, timeout=10)
            return _MinimalResponse(resp.read(), resp.getcode())

    class _MinimalResponse:
        def __init__(self, data: bytes, code: int):
            self._data = data
            self.status_code = code
        def json(self):
            return json.loads(self._data)
        @property
        def is_success(self):
            return 200 <= self.status_code < 300

    httpx = None  # type: ignore

API = "https://crawdad-production.up.railway.app"

SEVERITY_COLORS = {
    "critical": "\033[91m",  # red
    "high": "\033[93m",      # yellow
    "medium": "\033[33m",    # orange
    "low": "\033[90m",       # gray
}
NC = "\033[0m"
BOLD = "\033[1m"

COVERAGE_LABELS = {
    "blocked": "Blocked by Crawdad",
    "partial": "Pillar coverage",
    "awareness": "Monitoring",
}


def _client():
    if httpx:
        return httpx.Client(timeout=10)
    return _MinimalClient()


def _fetch_feed(limit: int = 5, severity: Optional[str] = None,
                threat_type: Optional[str] = None) -> dict:
    params = f"?limit={limit}"
    if severity:
        params += f"&severity={severity}"
    if threat_type:
        params += f"&type={threat_type}"
    client = _client()
    resp = client.get(f"{API}/api/threats/feed{params}")
    if not resp.is_success:
        return {"items": [], "total": 0}
    return resp.json()


def _fetch_stats() -> dict:
    client = _client()
    resp = client.get(f"{API}/api/threats/stats")
    if not resp.is_success:
        return {}
    return resp.json()


def _format_item(item: dict) -> str:
    sev = item.get("severity", "low")
    color = SEVERITY_COLORS.get(sev, "")
    title = item.get("title", "Unknown")
    source = item.get("source", "")
    published = item.get("published_at", "")[:10]
    coverage = COVERAGE_LABELS.get(item.get("crawdad_coverage", ""), "")
    score = item.get("relevance_score", 0)
    summary = item.get("summary", "")

    lines = [
        f"  {color}[{sev.upper()}]{NC} {BOLD}{title}{NC}",
        f"    {source} — {published} — Agent relevance: {score}/100",
    ]
    if summary:
        lines.append(f"    {summary[:120]}")
    if coverage:
        lines.append(f"    Coverage: {coverage}")
    return "\n".join(lines)


def threats_latest():
    """Show the 5 most recent threats."""
    data = _fetch_feed(limit=5)
    if not data.get("items"):
        print("No threats found.")
        return
    print(f"\n{BOLD}Latest AI Agent Threats{NC} ({data.get('total', 0)} total)\n")
    for item in data["items"]:
        print(_format_item(item))
        print()


def threats_critical():
    """Show critical threats only."""
    data = _fetch_feed(limit=10, severity="critical")
    if not data.get("items"):
        print("No critical threats found.")
        return
    print(f"\n{BOLD}Critical Threats{NC}\n")
    for item in data["items"]:
        print(_format_item(item))
        print()


def threats_type(threat_type: str):
    """Filter by threat type."""
    valid = ["prompt-injection", "supply-chain", "data-exfiltration",
             "model-manipulation", "access-control", "memory-poisoning"]
    if threat_type not in valid:
        print(f"Unknown type: {threat_type}")
        print(f"Valid types: {', '.join(valid)}")
        return
    data = _fetch_feed(limit=10, threat_type=threat_type)
    if not data.get("items"):
        print(f"No {threat_type} threats found.")
        return
    label = threat_type.replace("-", " ").title()
    print(f"\n{BOLD}{label} Threats{NC}\n")
    for item in data["items"]:
        print(_format_item(item))
        print()


def threats_stats():
    """Show threat statistics."""
    data = _fetch_stats()
    if not data:
        print("Could not fetch stats.")
        return
    print(f"\n{BOLD}Threat Intelligence Stats{NC}\n")
    print(f"  Total threats tracked:  {data.get('total_threats', 0)}")
    print(f"  Critical:               {data.get('critical', 0)}")
    print(f"  High:                   {data.get('high', 0)}")
    print(f"  Covered by Crawdad:     {data.get('crawdad_blocked', 0)}")
    print(f"  Last updated:           {data.get('last_updated', 'unknown')[:19]}")
    by_type = data.get("by_type", {})
    if by_type:
        print(f"\n  By type:")
        for t, count in sorted(by_type.items(), key=lambda x: -x[1]):
            print(f"    {t:24s} {count}")
    print()


def main():
    args = sys.argv[1:]
    if not args or args[0] == "latest":
        threats_latest()
    elif args[0] == "critical":
        threats_critical()
    elif args[0] == "type" and len(args) > 1:
        threats_type(args[1])
    elif args[0] == "stats":
        threats_stats()
    else:
        print("Usage: threats [latest|critical|stats|type <type>]")
        print("Types: prompt-injection, supply-chain, data-exfiltration,")
        print("       model-manipulation, access-control, memory-poisoning")


if __name__ == "__main__":
    main()
