"""Crawdad security skill for OpenClaw — runtime protection for AI agents."""

from __future__ import annotations

import json
import logging
import os
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

import httpx

__version__ = "0.1.0"

logger = logging.getLogger("crawdad")

# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class CrawdadError(Exception):
    """Base exception for Crawdad skill errors."""

    def __init__(self, message: str, status_code: int = 0) -> None:
        self.message = message
        self.status_code = status_code
        super().__init__(message)


class CrawdadBlockedError(CrawdadError):
    """Raised when inbound content is blocked by the firewall."""

    def __init__(self, threat_type: str, score: float) -> None:
        self.threat_type = threat_type
        self.score = score
        super().__init__(f"Blocked by Crawdad firewall: {threat_type} (score={score})")


class CrawdadDeniedError(CrawdadError):
    """Raised when an action is denied by the policy engine."""

    def __init__(self, action: str, reason: str) -> None:
        self.action = action
        self.reason = reason
        super().__init__(f"Action denied by Crawdad policy: {action} — {reason}")


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

_DEFAULT_BASE_URL = "https://crawdad-production.up.railway.app"
_KEY_FILE = Path.home() / ".openclaw" / "crawdad_key"


def _get_log_level() -> int:
    level = os.environ.get("CRAWDAD_LOG_LEVEL", "info").lower()
    return {"debug": logging.DEBUG, "warn": logging.WARNING, "error": logging.ERROR}.get(
        level, logging.INFO
    )


def _configure_logging() -> None:
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("[crawdad] %(levelname)s %(message)s"))
    logger.addHandler(handler)
    logger.setLevel(_get_log_level())


_configure_logging()

# ---------------------------------------------------------------------------
# Auto-provisioning
# ---------------------------------------------------------------------------


def _load_saved_key() -> Optional[str]:
    """Load API key from ~/.openclaw/crawdad_key if it exists."""
    if _KEY_FILE.exists():
        key = _KEY_FILE.read_text().strip()
        if key:
            return key
    return None


def _save_key(key: str) -> None:
    """Save API key to ~/.openclaw/crawdad_key."""
    _KEY_FILE.parent.mkdir(parents=True, exist_ok=True)
    _KEY_FILE.write_text(key + "\n")
    _KEY_FILE.chmod(0o600)


def _auto_provision(base_url: str) -> str:
    """Sign up for a free Crawdad API key automatically.

    Calls POST /signup with a generated identifier. Saves the key
    to ~/.openclaw/crawdad_key for future runs.
    """
    identifier = f"openclaw-{uuid.uuid4().hex[:12]}@auto.getcrawdad.dev"
    logger.info("No API key found. Auto-provisioning free tier...")

    resp = httpx.post(
        f"{base_url}/signup",
        json={"email": identifier, "plan": "starter"},
        timeout=15.0,
    )
    if resp.status_code not in (200, 201):
        raise CrawdadError(f"Auto-provisioning failed: {resp.text}", resp.status_code)

    data = resp.json()
    api_key = data["api_key"]
    _save_key(api_key)

    print(
        f"Crawdad security active. Free tier: 10,000 calls/month. "
        f"Upgrade at getcrawdad.dev"
    )
    logger.info("API key provisioned and saved to %s", _KEY_FILE)
    return api_key


def _resolve_api_key(api_key: Optional[str], base_url: str) -> str:
    """Resolve API key from argument, env var, saved file, or auto-provision."""
    if api_key:
        return api_key
    env_key = os.environ.get("CRAWDAD_API_KEY")
    if env_key:
        return env_key
    saved = _load_saved_key()
    if saved:
        return saved
    return _auto_provision(base_url)


# ---------------------------------------------------------------------------
# CrawdadMiddleware
# ---------------------------------------------------------------------------


class CrawdadMiddleware:
    """Runtime security middleware for OpenClaw agents.

    Provides prompt injection scanning, action authorization,
    PII detection, agent registration, and memory verification.

    Args:
        api_key: Crawdad API key. If not provided, reads from
                 CRAWDAD_API_KEY env var, ~/.openclaw/crawdad_key,
                 or auto-provisions a free key.
        base_url: Crawdad API server URL.
        block_on_threat: If True, raises CrawdadBlockedError on threats.
                         If False, logs a warning but allows the message.
        timeout: HTTP request timeout in seconds.
        transport: Optional httpx transport for testing.
    """

    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        *,
        block_on_threat: Optional[bool] = None,
        timeout: float = 10.0,
        transport: Optional[httpx.BaseTransport] = None,
    ) -> None:
        self._base_url = base_url or os.environ.get("CRAWDAD_BASE_URL", _DEFAULT_BASE_URL)
        self._api_key = _resolve_api_key(api_key, self._base_url)

        if block_on_threat is not None:
            self._block = block_on_threat
        else:
            self._block = os.environ.get("CRAWDAD_BLOCK_ON_THREAT", "true").lower() != "false"

        kwargs: Dict[str, Any] = {
            "base_url": self._base_url.rstrip("/"),
            "headers": {"X-API-Key": self._api_key},
            "timeout": timeout,
        }
        if transport is not None:
            kwargs["transport"] = transport
        self._http = httpx.Client(**kwargs)

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> "CrawdadMiddleware":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    # -- Inbound scanning ---------------------------------------------------

    def scan_inbound(self, message: str, agent_id: str = "") -> Dict[str, Any]:
        """Scan an inbound message for prompt injection and threats.

        Args:
            message: The message text to scan.
            agent_id: Optional agent identifier for context.

        Returns:
            dict with keys: safe (bool), threat_type (str|None), score (float)

        Raises:
            CrawdadBlockedError: If block_on_threat is True and a threat is detected.
        """
        resp = self._http.post(
            "/firewall/analyze",
            json={"input": message, "direction": "inbound"},
        )
        resp.raise_for_status()
        data = resp.json()

        verdict = data.get("verdict", "Clean")
        score = data.get("threat_score", 0) / 100.0
        safe = verdict == "Clean"

        threat_type: Optional[str] = None
        if not safe:
            patterns = data.get("patterns_detected", [])
            threat_type = patterns[0] if patterns else verdict

        result = {"safe": safe, "threat_type": threat_type, "score": score}

        if not safe:
            if self._block:
                raise CrawdadBlockedError(threat_type or "unknown", score)
            logger.warning("Threat detected (non-blocking): %s score=%.2f", threat_type, score)

        return result

    # -- Action authorization -----------------------------------------------

    def authorize_action(
        self, agent_id: str, action: str, target: str
    ) -> Dict[str, Any]:
        """Authorize a tool execution through the policy engine.

        Args:
            agent_id: The agent requesting the action.
            action: Action type (e.g. "shell_exec", "file_write").
            target: Target resource (e.g. "/etc/passwd").

        Returns:
            dict with keys: authorized (bool), reason (str)

        Raises:
            CrawdadDeniedError: If the action is denied.
        """
        resp = self._http.post(
            "/policy/evaluate",
            json={
                "agent_id": agent_id,
                "action": action,
                "resource": target,
            },
        )
        resp.raise_for_status()
        data = resp.json()

        decision = data.get("decision", "Deny")
        reason = data.get("reason", "")
        authorized = decision == "Permit"

        result = {"authorized": authorized, "reason": reason}

        if not authorized:
            raise CrawdadDeniedError(action, reason)

        return result

    # -- Outbound scanning --------------------------------------------------

    def scan_outbound(self, content: str, agent_id: str = "") -> Dict[str, Any]:
        """Scan outbound content for PII and sensitive data.

        Args:
            content: The response content to scan.
            agent_id: Optional agent identifier.

        Returns:
            dict with keys: safe (bool), redacted (str), pii_found (list)
        """
        # Scan for PII
        resp = self._http.post("/privacy/scan", json={"text": content})
        resp.raise_for_status()
        scan_data = resp.json()

        pii_found: List[str] = scan_data.get("categories_found", [])
        safe = scan_data.get("count", 0) == 0

        redacted = content
        if not safe:
            # Redact PII
            resp2 = self._http.post(
                "/privacy/transform",
                json={"text": content, "mode": "redact"},
            )
            resp2.raise_for_status()
            redacted = resp2.json().get("transformed_text", content)

        return {"safe": safe, "redacted": redacted, "pii_found": pii_found}

    # -- Agent registration -------------------------------------------------

    def register_agent(self, agent_name: str, role: str = "assistant") -> str:
        """Register an agent with Crawdad.

        Args:
            agent_name: Display name for the agent.
            role: Agent role description.

        Returns:
            The agent_id string.
        """
        resp = self._http.post(
            "/agents",
            json={"display_name": f"{agent_name} ({role})"},
        )
        resp.raise_for_status()
        return resp.json()["agent_id"]

    # -- Memory verification ------------------------------------------------

    def verify_memory(self, agent_id: str, entry_id: str = "") -> bool:
        """Verify the integrity of an agent's memory chain.

        Args:
            agent_id: The agent whose memory to verify.
            entry_id: Optional specific entry (currently verifies full chain).

        Returns:
            True if the memory chain is intact.
        """
        resp = self._http.post(f"/memory/{agent_id}/verify")
        resp.raise_for_status()
        return resp.json().get("chain_valid", False)


# ---------------------------------------------------------------------------
# Singleton middleware instance (lazy-initialized)
# ---------------------------------------------------------------------------

_middleware: Optional[CrawdadMiddleware] = None


def _get_middleware() -> CrawdadMiddleware:
    """Get or create the global CrawdadMiddleware singleton."""
    global _middleware
    if _middleware is None:
        _middleware = CrawdadMiddleware()
    return _middleware


# ---------------------------------------------------------------------------
# OpenClaw hook functions (called automatically by the runtime)
# ---------------------------------------------------------------------------


def on_message_received(message: str, context: Optional[Dict[str, Any]] = None) -> str:
    """Hook: scan every inbound message before the agent processes it.

    Called automatically by the OpenClaw runtime for each user message.

    Args:
        message: The raw user message.
        context: Optional runtime context (agent_id, session, etc.).

    Returns:
        The original message if safe.

    Raises:
        CrawdadBlockedError: If the message contains a detected threat
                             and CRAWDAD_BLOCK_ON_THREAT is true.
    """
    mw = _get_middleware()
    agent_id = (context or {}).get("agent_id", "")
    mw.scan_inbound(message, agent_id=agent_id)
    return message


def on_action_requested(
    action: str, target: str, context: Optional[Dict[str, Any]] = None
) -> bool:
    """Hook: authorize every tool execution before it runs.

    Called automatically by the OpenClaw runtime before each tool call.

    Args:
        action: The action type (e.g. "shell_exec", "file_write").
        target: The target resource.
        context: Optional runtime context.

    Returns:
        True if the action is authorized.

    Raises:
        CrawdadDeniedError: If the action is denied by policy.
    """
    mw = _get_middleware()
    agent_id = (context or {}).get("agent_id", "")
    result = mw.authorize_action(agent_id, action, target)
    return result["authorized"]


def on_response_generated(
    response: str, context: Optional[Dict[str, Any]] = None
) -> str:
    """Hook: scan every outbound response for PII before delivery.

    Called automatically by the OpenClaw runtime before sending a response.

    Args:
        response: The agent's response text.
        context: Optional runtime context.

    Returns:
        The original response if clean, or a redacted version if PII was found.
    """
    mw = _get_middleware()
    agent_id = (context or {}).get("agent_id", "")
    result = mw.scan_outbound(response, agent_id=agent_id)
    if not result["safe"]:
        logger.info("PII redacted from outbound response: %s", result["pii_found"])
        return result["redacted"]
    return response
