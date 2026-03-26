# crawdad-openclaw

The official Crawdad security skill for OpenClaw. Protects every agent from prompt injection, unauthorized tool execution, and PII leakage — automatically, with zero configuration.

```
git clone https://github.com/AndrewSispoidis/crawdad-openclaw ~/.openclaw/skills/crawdad
```

That's it. On first run the skill provisions a free API key (10,000 calls/month) and hooks into every message, tool call, and response your agent processes. Also works with Claude Code, Claude CoWork, LangChain, CrewAI, and AutoGen.

## Why This Matters

OpenClaw agents execute tools — shell commands, browser actions, file writes, API calls — based on user messages. A single prompt injection can hijack the entire pipeline.

CVE-2026-25253 demonstrated that OpenClaw agents are vulnerable to indirect prompt injection through skill content, memory files, and multi-turn context manipulation. Crawdad sits between the user and your agent's tool execution layer, scanning every input and gating every action.

## What It Does

| Hook | When | What |
|------|------|------|
| `on_message_received` | Every inbound message | Scans for prompt injection, obfuscated attacks, instruction density escalation. Blocks malicious input before your agent sees it. |
| `on_action_requested` | Every tool call | Evaluates the action against policy rules. Denies dangerous commands (`rm -rf`, writes to `~/.ssh`), escalates risky operations. |
| `on_response_generated` | Every outbound response | Scans for PII (email, phone, SSN, etc.) and credentials (API keys, SSH keys). Redacts before delivery. |

## Installation

```bash
# Via ClawHub
clawhub install crawdad

# Or via pip
pip install crawdad-openclaw
```

## Configuration

All configuration is via environment variables. None are required — the skill works out of the box.

| Variable | Default | Description |
|----------|---------|-------------|
| `CRAWDAD_API_KEY` | Auto-provisioned | Your Crawdad API key. Get one at [getcrawdad.dev](https://getcrawdad.dev). |
| `CRAWDAD_BASE_URL` | `https://crawdad-production.up.railway.app` | Crawdad API server URL. |
| `CRAWDAD_BLOCK_ON_THREAT` | `true` | Block messages containing threats. Set to `false` to log-only. |
| `CRAWDAD_LOG_LEVEL` | `info` | Log verbosity: `debug`, `info`, `warn`, `error`. |

## Getting an API Key

The skill auto-provisions a free-tier key on first run. For higher limits or a team account:

1. Go to [getcrawdad.dev](https://getcrawdad.dev)
2. Sign up (free tier: 10,000 calls/month, 5 agents)
3. Set the key: `export CRAWDAD_API_KEY=crd_live_...`

### Plans

| Plan | Calls/month | Agents | Price |
|------|------------|--------|-------|
| Starter | 10,000 | 5 | Free |
| Developer | 100,000 | 25 | - |
| Team | 1,000,000 | 100 | - |
| Business | 10,000,000 | Unlimited | - |

See [getcrawdad.dev](https://getcrawdad.dev) for pricing.

## Direct Usage

You can also use the middleware directly in your code:

```python
from crawdad_skill import CrawdadMiddleware

mw = CrawdadMiddleware(api_key="crd_live_...")

# Scan input
result = mw.scan_inbound("user message here")
# {"safe": True, "threat_type": None, "score": 0.05}

# Authorize a tool call
result = mw.authorize_action(agent_id, "file_write", "/tmp/output.txt")
# {"authorized": True, "reason": ""}

# Scan output for PII
result = mw.scan_outbound("Contact john@example.com")
# {"safe": False, "redacted": "Contact [REDACTED]", "pii_found": ["email"]}
```

## Threat Intelligence

Live feed of emerging threats to AI agents. Updated every 4 hours from 10 security sources. No API key required.

```bash
# Show latest threats
python3 crawdad_threats.py latest

# Critical threats only
python3 crawdad_threats.py critical

# Filter by type
python3 crawdad_threats.py type supply-chain

# Summary statistics
python3 crawdad_threats.py stats
```

Types: `prompt-injection`, `supply-chain`, `data-exfiltration`, `model-manipulation`, `access-control`, `memory-poisoning`

## FAQ

**Does this slow down my agent?**
No. Crawdad adds <10ms p99 latency per call. The firewall scan, policy evaluation, and PII detection run in parallel on the server side.

**Does Crawdad see my agent's data?**
Crawdad uses a zero-knowledge architecture. With the sidecar installed, all scanning happens locally — content never leaves your machine. We receive only signed operation counts for billing. Run `crawdad verify` for a cryptographic attestation. Cloud API mode is available for development convenience but the sidecar is recommended for production.

**Can I run this air-gapped?**
Not with the hosted API. Crawdad's server component is source-available (BSL 1.1) and can be self-hosted for air-gapped deployments. Contact contact@getcrawdad.dev for on-premises licensing.

**What happens if the Crawdad API is down?**
The skill raises a connection error. Configure your agent to fail-closed (recommended) or fail-open based on your security requirements.

**Can I customize the policies?**
Yes. Use the Crawdad API directly to add custom policy rules:
```python
from crawdad_skill import CrawdadMiddleware
mw = CrawdadMiddleware()
mw._http.post("/policy/rules", json={"rule_type": "ActionBased", "condition": "shell_exec", "action": "Deny"})
```

## License

Apache 2.0 — see [LICENSE](LICENSE).
