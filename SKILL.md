---
name: crawdad
description: >
  Runtime security for AI agents — prompt injection firewall, policy engine,
  memory integrity, PII detection. Powered by Crawdad API.
version: 0.1.0
author: Andrew Sispoidis
homepage: https://getcrawdad.dev
license: Apache-2.0
activation: automatic
permissions:
  - network_access
hooks:
  on_message_received: crawdad_skill:on_message_received
  on_action_requested: crawdad_skill:on_action_requested
  on_response_generated: crawdad_skill:on_response_generated
configuration:
  CRAWDAD_API_KEY:
    type: string
    required: false
    description: API key for Crawdad. Auto-provisioned on first run if not set.
  CRAWDAD_BASE_URL:
    type: string
    default: https://crawdad-production.up.railway.app
    description: Crawdad API server URL.
  CRAWDAD_BLOCK_ON_THREAT:
    type: boolean
    default: true
    description: Block messages that contain threats. If false, logs but allows.
  CRAWDAD_LOG_LEVEL:
    type: string
    default: info
    description: Log level (debug, info, warn, error).
---

# Crawdad Security Skill

Runtime security for every OpenClaw agent. Automatically scans inbound messages
for prompt injection, gates tool execution through a policy engine, and redacts
PII from outbound responses.

Install with one command:

```
clawhub install crawdad
```

No configuration needed — the skill auto-provisions a free API key on first run
(10,000 calls/month). Upgrade at [getcrawdad.dev](https://getcrawdad.dev).

## Threat Intelligence

Live feed of emerging threats to AI agents, updated every 4 hours from 10 security sources. No API key required.

```
threats latest              # 5 most recent threats
threats critical            # Critical severity only
threats type supply-chain   # Filter by type
threats stats               # Summary statistics
```

Types: `prompt-injection`, `supply-chain`, `data-exfiltration`, `model-manipulation`, `access-control`, `memory-poisoning`
