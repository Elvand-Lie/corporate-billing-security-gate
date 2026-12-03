"""Unit tests for the Groq/OpenAI-compatible LLM client."""

from __future__ import annotations

import json
from typing import Any, Dict

import httpx
import pytest

from gate.ast_scanner import RouteSlice
from gate.llm_client import analyze_route


def _sample_route() -> RouteSlice:
    return RouteSlice(
        file_path="app/main.py",
        function_name="download_invoice",
        http_method="GET",
        route_path="/api/invoices/{invoice_id}",
        start_line=36,
        end_line=48,
        source_code=(
            '@app.get("/api/invoices/{invoice_id}", response_model=Invoice)\n'
            "def download_invoice(invoice_id: int, current_user: User = Depends(get_current_user)) -> Invoice:\n"
            "    invoice = INVOICES_BY_ID.get(invoice_id)\n"
            "    return invoice\n"
        ),
    )


def _valid_llm_json() -> str:
    return json.dumps(
        {
            "vulnerability_hypothesis": "BOLA (CWE-639)",
            "exploit_request": {
                "method": "GET",
                "path": "/api/invoices/1042",
                "attacker_token": "token_user_b",
                "victim_id": "user_a",
            },
            "expected_safe_status": 403,
            "patched_function_code": (
                '@app.get("/api/invoices/{invoice_id}", response_model=Invoice)\n'
                "def download_invoice(invoice_id: int, current_user: User = Depends(get_current_user)) -> Invoice:\n"
                "    invoice = INVOICES_BY_ID.get(invoice_id)\n"
                "    if invoice.owner_id != current_user.id:\n"
                '        raise HTTPException(status_code=403, detail="Forbidden")\n'
                "    return invoice\n"
            ),
            "explanation": "Missing ownership check allows BOLA. Enforce invoice.owner_id == current_user.id.",
        }
    )


def _configure_mock_groq(
    monkeypatch: pytest.MonkeyPatch,
    handler: Any,
    api_key: str = "test-key",
) -> None:
    transport = httpx.MockTransport(handler)
    real_client = httpx.Client

    def mock_client(*args: Any, **kwargs: Any) -> httpx.Client:
        kwargs["transport"] = transport
        return real_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "Client", mock_client)
    monkeypatch.setenv("LLM_BASE_URL", "https://api.groq.com/openai/v1")
    monkeypatch.setenv("LLM_API_KEY", api_key)
    monkeypatch.setenv("LLM_MODEL", "qwen/qwen3.8-27b")


def test_groq_payload_strips_think_tags_and_formats_provider(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: Dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["payload"] = json.loads(request.content.decode("utf-8"))
        content = f"<think>internal chain of thought</think>\n```json\n{_valid_llm_json()}\n```"
        return httpx.Response(200, json={"choices": [{"message": {"content": content}}]})

    _configure_mock_groq(monkeypatch, handler)

    result = analyze_route(_sample_route())

    assert captured["url"] == "https://api.groq.com/openai/v1/chat/completions"
    assert captured["payload"]["reasoning_format"] == "hidden"
    assert captured["payload"]["max_tokens"] == 650
    assert captured["payload"]["response_format"] == {"type": "json_object"}
    assert result.model_provider == "qwen/qwen3.8-27b (api.groq.com)"
    assert result.exploit_request.path == "/api/invoices/1042"


def test_live_http_error_logs_and_raises_without_fallback(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"error": {"message": "Invalid API Key"}})

    _configure_mock_groq(monkeypatch, handler, api_key="bad-key")

    with pytest.raises(RuntimeError, match="HTTP 401"):
        analyze_route(_sample_route())

    err = capsys.readouterr().err
    assert "401" in err
    assert "Invalid API Key" in err


def test_live_parse_error_logs_and_raises_without_fallback(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"choices": [{"message": {"content": "not valid json"}}]})

    _configure_mock_groq(monkeypatch, handler)

    with pytest.raises(ValueError, match="Failed to parse LLM JSON output"):
        analyze_route(_sample_route())

    err = capsys.readouterr().err
    assert "not valid json" in err


def test_groq_retries_429_then_succeeds(monkeypatch: pytest.MonkeyPatch) -> None:
    attempts = {"count": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        attempts["count"] += 1
        if attempts["count"] == 1:
            return httpx.Response(429, headers={"retry-after": "1"}, json={"error": {"message": "rate limit"}})
        return httpx.Response(200, json={"choices": [{"message": {"content": _valid_llm_json()}}]})

    _configure_mock_groq(monkeypatch, handler)
    monkeypatch.setattr("gate.llm_client.time.sleep", lambda _: None)

    result = analyze_route(_sample_route())

    assert attempts["count"] == 2
    assert result.model_provider == "qwen/qwen3.8-27b (api.groq.com)"
