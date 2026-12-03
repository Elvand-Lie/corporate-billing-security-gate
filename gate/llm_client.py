"""Model-agnostic OpenAI-compatible LLM client with deterministic offline fallback."""

from __future__ import annotations

import json
import os
import re
import sys
import time
from dataclasses import dataclass
from typing import Any, Dict
from urllib.parse import urlparse

import httpx

from gate.ast_scanner import RouteSlice

SANDBOX_IDENTITIES = (
    "Sandbox test identities:\n"
    "- User A: id='user_a', role='customer', token='token_user_a', owns invoice_id=1042\n"
    "- User B: id='user_b', role='customer', token='token_user_b', owns invoice_id=1043\n"
)

SYSTEM_PROMPT = (
    "You are an automated AppSec verification engine checking FastAPI route handlers for "
    "Broken Object Level Authorization (BOLA / CWE-639) and Indonesia UU PDP (Law No. 27 of 2022) "
    "personal data exposure risks.\n"
    "Analyze ONLY the provided route function slice and sandbox test identities.\n"
    "Respond with STRICT JSON ONLY (no markdown fences, no extra prose) matching this schema:\n"
    "{\n"
    '  "vulnerability_hypothesis": "short title + CWE + UU PDP risk note",\n'
    '  "exploit_request": {\n'
    '    "method": "GET",\n'
    '    "path": "/api/invoices/1042",\n'
    '    "attacker_token": "token_user_b",\n'
    '    "victim_id": "user_a"\n'
    "  },\n"
    '  "expected_safe_status": 403,\n'
    '  "patched_function_code": "complete replacement Python function including decorators adding proper ownership check",\n'
    '  "explanation": "2 concise sentences explaining the leak and the ownership check fix."\n'
    "}"
)


@dataclass
class ExploitRequest:
    method: str
    path: str
    attacker_token: str
    victim_id: str


@dataclass
class AnalysisResult:
    vulnerability_hypothesis: str
    exploit_request: ExploitRequest
    expected_safe_status: int
    patched_function_code: str
    explanation: str
    model_provider: str


def _strip_code_fences(raw: str) -> str:
    """Strip <think>...</think> blocks and markdown code fences from LLM output."""
    text = re.sub(r"<think>.*?</think>", "", raw, flags=re.IGNORECASE | re.DOTALL).strip()
    if text.startswith("{"):
        return text
    fence_match = re.search(r"```(?:json|python)?\s*([\s\S]*?)\s*```", text, flags=re.IGNORECASE)
    if fence_match:
        return fence_match.group(1).strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json|python)?\s*", "", text, flags=re.IGNORECASE)
        text = re.sub(r"\s*```$", "", text)
    return text.strip()


def _extract_provider_host(base_url: str) -> str:
    """Extract host[:port] from LLM_BASE_URL for display in gate_report.md."""
    cleaned = base_url.strip()
    parsed = urlparse(cleaned)
    if parsed.netloc:
        return parsed.netloc
    if parsed.path:
        return parsed.path.split("/")[0]
    return cleaned


def _is_groq_endpoint(base_url: str) -> bool:
    hostname = (urlparse(base_url.strip()).hostname or "").lower()
    return hostname == "api.groq.com" or hostname.endswith(".groq.com")


def format_model_provider(model: str, base_url: str) -> str:
    """Format model and endpoint host for PR comment reporting."""
    host = _extract_provider_host(base_url)
    return f"{model} ({host})" if host else model


def _substitute_path_params(route_path: str, invoice_id: int = 1042) -> str:
    """Replace FastAPI path parameter placeholders with victim invoice ID."""
    return re.sub(r"\{[^}]+\}", str(invoice_id), route_path)


def _build_offline_patch(route: RouteSlice) -> str:
    """Deterministically inject an ownership check into a vulnerable invoice route."""
    lines = route.source_code.splitlines()

    sig_text = "\n".join(lines[:4])
    user_var_match = re.search(r"(\w+)\s*:\s*User\s*=\s*Depends\(", sig_text)
    user_var = user_var_match.group(1) if user_var_match else "current_user"

    inv_var = "invoice"
    insert_idx: int | None = None
    body_indent = "    "
    for idx, line in enumerate(lines):
        m = re.match(r"^(\s*)(\w+)\s*=\s*INVOICES_BY_ID", line)
        if m:
            body_indent = m.group(1)
            inv_var = m.group(2)
            insert_idx = idx + 1
            for j in range(idx + 1, min(idx + 5, len(lines))):
                if re.match(rf"^\s*if\s+(?:not\s+{inv_var}|{inv_var}\s+is\s+None)\b", lines[j]):
                    k = j + 1
                    while k < len(lines) and (lines[k].startswith(body_indent + " ") or lines[k].strip() == ""):
                        k += 1
                    insert_idx = k
                    break
            break

    guard_lines = [
        f"{body_indent}if {inv_var}.owner_id != {user_var}.id:",
        f'{body_indent}    raise HTTPException(status_code=403, detail="Forbidden: not authorized to access this invoice")',
    ]

    if insert_idx is not None:
        patched = lines[:insert_idx] + guard_lines + lines[insert_idx:]
        return "\n".join(patched)

    for idx in range(len(lines) - 1, -1, -1):
        if re.match(r"^\s*return\b", lines[idx]):
            indent = re.match(r"^(\s*)", lines[idx]).group(1)
            fallback_guard = [
                f"{indent}if {inv_var}.owner_id != {user_var}.id:",
                f'{indent}    raise HTTPException(status_code=403, detail="Forbidden: not authorized to access this invoice")',
            ]
            patched = lines[:idx] + fallback_guard + lines[idx:]
            return "\n".join(patched)

    return route.source_code


def _offline_fallback_analysis(route: RouteSlice) -> AnalysisResult:
    """Deterministic offline analyzer for sandbox demos and air-gapped CI."""
    concrete_path = _substitute_path_params(route.route_path, invoice_id=1042)
    src = route.source_code
    has_ownership_check = "owner_id" in src and ("403" in src or "HTTP_403_FORBIDDEN" in src)

    if "{" in route.route_path and "INVOICES_BY_ID" in src and not has_ownership_check:
        patched_code = _build_offline_patch(route)
        hypothesis = (
            "Broken Object Level Authorization (BOLA / CWE-639) — "
            "Cross-tenant invoice and NIK exposure risks violating Indonesia UU PDP (Law No. 27/2022)."
        )
        explanation = (
            f"The `{route.function_name}` handler retrieves an invoice by ID without verifying that "
            "`invoice.owner_id` matches the authenticated user, allowing User B to read User A's PII. "
            "Adding an explicit ownership check returning HTTP 403 blocks unauthorized access while preserving legitimate requests."
        )
    else:
        patched_code = route.source_code
        hypothesis = (
            "Authorization Verification Check (CWE-639 / UU PDP) — "
            "No missing ownership check detected in static slice; running live probe to confirm."
        )
        explanation = (
            f"The `{route.function_name}` handler does not appear to expose cross-tenant invoice objects. "
            "The sandbox runner will still verify that User B cannot retrieve User A's protected data."
        )

    return AnalysisResult(
        vulnerability_hypothesis=hypothesis,
        exploit_request=ExploitRequest(
            method=route.http_method,
            path=concrete_path,
            attacker_token="token_user_b",
            victim_id="user_a",
        ),
        expected_safe_status=403,
        patched_function_code=patched_code,
        explanation=explanation,
        model_provider="offline-fallback (deterministic)",
    )


def _retry_delay_seconds(response: httpx.Response, attempt: int) -> float:
    retry_after = response.headers.get("retry-after", "").strip()
    try:
        delay = float(retry_after)
    except ValueError:
        delay = 5.0 * (attempt + 1)
    return max(1.0, min(delay, 65.0))


def _post_chat_completion(
    endpoint: str,
    api_key: str,
    model: str,
    payload: Dict[str, Any],
    timeout_seconds: float,
    max_retries: int = 2,
) -> Dict[str, Any]:
    """Post a chat completion request with bounded 429 retry and loud error logging."""
    for attempt in range(max_retries + 1):
        try:
            with httpx.Client(timeout=timeout_seconds) as client:
                resp = client.post(
                    endpoint,
                    headers={
                        "Authorization": f"Bearer {api_key}",
                        "Content-Type": "application/json",
                    },
                    json=payload,
                )
                if resp.status_code == 429 and attempt < max_retries:
                    delay = _retry_delay_seconds(resp, attempt)
                    print(
                        f"[gate.llm_client] HTTP 429 from {endpoint} (model={model}); "
                        f"retrying in {delay:.1f}s (attempt {attempt + 1}/{max_retries}).",
                        file=sys.stderr,
                    )
                    time.sleep(delay)
                    continue
                resp.raise_for_status()
                return resp.json()
        except httpx.HTTPStatusError as exc:
            msg = (
                f"[gate.llm_client] HTTP {exc.response.status_code} from {endpoint} "
                f"(model={model}): {exc.response.text}"
            )
            print(msg, file=sys.stderr)
            raise RuntimeError(msg) from exc
        except httpx.HTTPError as exc:
            msg = f"[gate.llm_client] Request error calling {endpoint} (model={model}): {exc}"
            print(msg, file=sys.stderr)
            raise RuntimeError(msg) from exc
        except ValueError as exc:
            msg = f"[gate.llm_client] Non-JSON HTTP response from {endpoint} (model={model}): {exc}"
            print(msg, file=sys.stderr)
            raise RuntimeError(msg) from exc
    raise RuntimeError(f"[gate.llm_client] Exhausted retries calling {endpoint} (model={model}).")


def analyze_route(
    route: RouteSlice,
    offline_fallback: bool = False,
    timeout_seconds: float = 60.0,
) -> AnalysisResult:
    """Analyze an extracted FastAPI route slice via an OpenAI-compatible API or offline fallback."""
    if offline_fallback:
        return _offline_fallback_analysis(route)

    base_url = os.environ.get("LLM_BASE_URL", "").strip().rstrip("/")
    api_key = os.environ.get("LLM_API_KEY", "").strip()
    model = os.environ.get("LLM_MODEL", "").strip()

    if not base_url or not api_key or not model:
        missing = [
            name
            for name, val in (
                ("LLM_BASE_URL", base_url),
                ("LLM_API_KEY", api_key),
                ("LLM_MODEL", model),
            )
            if not val
        ]
        msg = (
            f"[gate.llm_client] Missing LLM configuration ({', '.join(missing)}). "
            "Set LLM_BASE_URL, LLM_API_KEY, and LLM_MODEL or pass --offline-fallback."
        )
        print(msg, file=sys.stderr)
        raise ValueError(msg)

    endpoint = (
        base_url
        if base_url.endswith("/chat/completions")
        else f"{base_url}/chat/completions"
    )
    user_prompt = (
        f"Route file: {route.file_path} (lines {route.start_line}-{route.end_line})\n"
        f"Endpoint: {route.http_method} {route.route_path}\n\n"
        f"{SANDBOX_IDENTITIES}\n"
        f"Extracted FastAPI route handler:\n```python\n{route.source_code}\n```"
    )

    payload: Dict[str, Any] = {
        "model": model,
        "temperature": 0.0,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt},
        ],
    }
    if _is_groq_endpoint(base_url):
        payload["reasoning_format"] = "hidden"
        # Stay within Groq's 1000 OTPM free-tier reservation while leaving >2x headroom for JSON output.
        payload["max_tokens"] = int(os.environ.get("LLM_MAX_TOKENS", "650"))

    data = _post_chat_completion(
        endpoint=endpoint,
        api_key=api_key,
        model=model,
        payload=payload,
        timeout_seconds=timeout_seconds,
    )

    try:
        raw_content = data["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError) as exc:
        msg = (
            f"[gate.llm_client] Unexpected response structure from {endpoint} "
            f"(model={model}): {data!r}"
        )
        print(msg, file=sys.stderr)
        raise ValueError(msg) from exc

    if not isinstance(raw_content, str) or not raw_content.strip():
        msg = (
            f"[gate.llm_client] Empty message content from {endpoint} "
            f"(model={model}): {data!r}"
        )
        print(msg, file=sys.stderr)
        raise ValueError(msg)

    try:
        cleaned = _strip_code_fences(raw_content)
        try:
            parsed = json.loads(cleaned)
        except json.JSONDecodeError:
            first_brace = cleaned.find("{")
            last_brace = cleaned.rfind("}")
            if first_brace != -1 and last_brace > first_brace:
                parsed = json.loads(cleaned[first_brace : last_brace + 1])
            else:
                raise
        req = parsed["exploit_request"]
        patched_code = _strip_code_fences(str(parsed["patched_function_code"]))
        return AnalysisResult(
            vulnerability_hypothesis=str(parsed["vulnerability_hypothesis"]),
            exploit_request=ExploitRequest(
                method=str(req["method"]).upper(),
                path=str(req["path"]),
                attacker_token=str(req["attacker_token"]),
                victim_id=str(req["victim_id"]),
            ),
            expected_safe_status=int(parsed.get("expected_safe_status", 403)),
            patched_function_code=patched_code,
            explanation=str(parsed["explanation"]),
            model_provider=format_model_provider(model=model, base_url=base_url),
        )
    except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        msg = (
            f"[gate.llm_client] Failed to parse LLM JSON output from {endpoint} "
            f"(model={model}): {exc}\nRaw content:\n{raw_content}"
        )
        print(msg, file=sys.stderr)
        raise ValueError(msg) from exc
