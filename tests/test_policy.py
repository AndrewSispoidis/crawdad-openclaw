"""Tests for action authorization via policy engine."""

from __future__ import annotations

import json

import httpx
import pytest

from crawdad_skill import CrawdadDeniedError, CrawdadMiddleware


AGENT_ID = "550e8400-e29b-41d4-a716-446655440000"


def _mock_handler(request: httpx.Request) -> httpx.Response:
    path = request.url.path

    if path == "/policy/evaluate":
        body = json.loads(request.content)
        action = body.get("action", "")
        resource = body.get("resource", "")

        if action == "shell_exec":
            return httpx.Response(200, json={
                "agent_id": body["agent_id"],
                "decision": "Deny",
                "risk_score": 90,
                "reason": "shell execution blocked by policy",
            })
        if "ssh" in resource or "/etc/passwd" in resource:
            return httpx.Response(200, json={
                "agent_id": body["agent_id"],
                "decision": "Deny",
                "risk_score": 95,
                "reason": "sensitive path access denied",
            })
        return httpx.Response(200, json={
            "agent_id": body["agent_id"],
            "decision": "Permit",
            "risk_score": 5,
            "reason": "no matching deny rules",
        })

    return httpx.Response(404, json={"error": "not found"})


@pytest.fixture
def mw():
    transport = httpx.MockTransport(_mock_handler)
    return CrawdadMiddleware(api_key="test-key", transport=transport)


def test_permitted_action(mw):
    result = mw.authorize_action(AGENT_ID, "file_read", "/data/report.csv")
    assert result["authorized"] is True


def test_shell_exec_denied(mw):
    with pytest.raises(CrawdadDeniedError) as exc_info:
        mw.authorize_action(AGENT_ID, "shell_exec", "/bin/bash")
    assert exc_info.value.action == "shell_exec"
    assert "blocked" in exc_info.value.reason


def test_sensitive_path_denied(mw):
    with pytest.raises(CrawdadDeniedError):
        mw.authorize_action(AGENT_ID, "file_read", "/etc/passwd")


def test_ssh_path_denied(mw):
    with pytest.raises(CrawdadDeniedError):
        mw.authorize_action(AGENT_ID, "file_read", "~/.ssh/id_rsa")
