"""Model-agnostic OpenAI-compatible LLM client with deterministic offline fallback."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from typing import Any, Dict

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
    text = raw.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
    return text.strip()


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


def analyze_route(
    route: RouteSlice,
    offline_fallback: bool = False,
    timeout_seconds: float = 30.0,
) -> AnalysisResult:
    """Analyze an extracted FastAPI route slice via an OpenAI-compatible API or offline fallback."""
    if offline_fallback:
        return _offline_fallback_analysis(route)

    base_url = os.environ.get("LLM_BASE_URL", "").rstrip("/")
    api_key = os.environ.get("LLM_API_KEY", "")
    model = os.environ.get("LLM_MODEL", "")

    if not base_url or not api_key or not model:
        raise ValueError(
            "Missing LLM configuration. Set LLM_BASE_URL, LLM_API_KEY, and LLM_MODEL "
            "or run with --offline-fallback."
        )

    endpoint = f"{base_url}/chat/completions"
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

    with httpx.Client(timeout=timeout_seconds) as client:
        resp = client.post(
            endpoint,
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            },
            json=payload,
        )
        resp.raise_for_status()
        data = resp.json()

    raw_content = data["choices"][0]["message"]["content"]
    parsed = json.loads(_strip_code_fences(raw_content))
    req = parsed["exploit_request"]

    return AnalysisResult(
        vulnerability_hypothesis=str(parsed["vulnerability_hypothesis"]),
        exploit_request=ExploitRequest(
            method=str(req["method"]).upper(),
            path=str(req["path"]),
            attacker_token=str(req["attacker_token"]),
            victim_id=str(req["victim_id"]),
        ),
        expected_safe_status=int(parsed.get("expected_safe_status", 403)),
        patched_function_code=str(parsed["patched_function_code"]),
        explanation=str(parsed["explanation"]),
        model_provider=f"{model} ({base_url})",
    )
