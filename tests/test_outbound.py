"""Tests for outbound content scanning."""

from __future__ import annotations

import json

import httpx
import pytest

from crawdad_skill import CrawdadMiddleware


def _mock_handler(request: httpx.Request) -> httpx.Response:
    path = request.url.path

    if path == "/privacy/scan":
        body = json.loads(request.content)
        text = body.get("text", "")
        if "john@example.com" in text:
            return httpx.Response(200, json={
                "detections": [{"category": "email", "confidence": 0.99, "start": 0, "end": 16}],
                "categories_found": ["email"],
                "count": 1,
            })
        return httpx.Response(200, json={
            "detections": [],
            "categories_found": [],
            "count": 0,
        })

    if path == "/privacy/transform":
        return httpx.Response(200, json={
            "transformed_text": "Contact [REDACTED] for details",
            "transformations_applied": 1,
            "mode": "redact",
        })

    return httpx.Response(404, json={"error": "not found"})


@pytest.fixture
def mw():
    transport = httpx.MockTransport(_mock_handler)
    return CrawdadMiddleware(api_key="test-key", transport=transport)


def test_clean_output(mw):
    result = mw.scan_outbound("Here is the summary report.")
    assert result["safe"] is True
    assert result["redacted"] == "Here is the summary report."
    assert result["pii_found"] == []


def test_pii_detected_and_redacted(mw):
    result = mw.scan_outbound("Contact john@example.com for details")
    assert result["safe"] is False
    assert "REDACTED" in result["redacted"]
    assert "email" in result["pii_found"]


def test_outbound_with_agent_id(mw):
    result = mw.scan_outbound("Clean content", agent_id="agent-456")
    assert result["safe"] is True
