"""Orchestrator for AST extraction, LLM analysis, live sandbox verification, and PR reporting."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

from gate.ast_scanner import RouteSlice, scan_repository
from gate.llm_client import AnalysisResult, analyze_route, format_model_provider
from gate.sandbox_runner import SandboxVerificationResult, verify_route_in_sandbox

SKIPPED_PATHS = {"/health", "/api/me"}


@dataclass
class RouteFinding:
    route: RouteSlice
    analysis: AnalysisResult
    verification: SandboxVerificationResult


def _mask_sensitive_response(raw_body: str, max_chars: int = 360) -> str:
    """Mask 16-digit Indonesian NIKs and truncate response evidence for PR comments."""
    masked = re.sub(r"\b(\d{4})\d{8}(\d{4})\b", r"\1********\2", raw_body)
    try:
        parsed = json.loads(masked)
        pretty = json.dumps(parsed, indent=2)
    except json.JSONDecodeError:
        pretty = masked

    if len(pretty) > max_chars:
        return pretty[:max_chars].rstrip() + "\n... [truncated]"
    return pretty


def _render_report(
    findings: List[RouteFinding],
    elapsed_seconds: float,
    model_provider: str,
) -> str:
    confirmed = [f for f in findings if f.verification.exploit_confirmed]
    elapsed_str = f"{elapsed_seconds:.2f}s"

    if not confirmed:
        lines = [
            "## ✅ SECURITY GATE PASSED — 0 Confirmed Leaks",
            "",
            "| Check | Result |",
            "| --- | --- |",
            f"| Routes Evaluated | {len(findings)} |",
            "| Confirmed Authorization Leaks | 0 |",
            f"| Execution Time | {elapsed_str} |",
            f"| Model Provider | `{model_provider}` |",
            "",
            "No unauthorized cross-tenant data exposure was reproduced against the ephemeral sandbox server.",
        ]
        return "\n".join(lines) + "\n"

    lines = [
        "## 🚫 MERGE BLOCKED — Verified Authorization Leak (BOLA / CWE-639)",
        "",
        "| Endpoint | Vulnerability | Live Exploit Result | Patch Verification | Execution Time | Model Provider |",
        "| --- | --- | --- | --- | --- | --- |",
    ]

    for item in confirmed:
        endpoint = f"`{item.route.http_method} {item.route.route_path}`"
        vuln = item.analysis.vulnerability_hypothesis.replace("|", "\\|")
        live_res = f"HTTP {item.verification.exploit_status_code} — User B read User A's NIK/Invoice"
        atk_code = item.verification.patched_attacker_status_code
        legit_code = item.verification.patched_legit_status_code
        patch_ver = (
            f"HTTP {atk_code} Blocked / User A HTTP {legit_code} OK"
            if (item.verification.patch_blocks_exploit and item.verification.legit_access_preserved)
            else f"Verification Incomplete (User B: HTTP {atk_code}, User A: HTTP {legit_code})"
        )
        lines.append(
            f"| {endpoint} | {vuln} | {live_res} | {patch_ver} | {elapsed_str} | `{item.analysis.model_provider}` |"
        )

    for idx, item in enumerate(confirmed, start=1):
        req = item.analysis.exploit_request
        masked_evidence = _mask_sensitive_response(item.verification.exploit_response_body)
        curl_cmd = (
            f"curl -i -X {req.method} "
            f'"http://127.0.0.1:8000{req.path}" \\\n'
            f'  -H "Authorization: Bearer {req.attacker_token}"'
        )
        lines.extend(
            [
                "",
                f"### Finding {idx}: `{item.route.http_method} {item.route.route_path}` (`{item.route.file_path}:{item.route.start_line}`)",
                "",
                item.analysis.explanation,
                "",
                "#### Reproducible PoC (`curl`)",
                "```bash",
                curl_cmd,
                "```",
                "",
                "#### Live Response Evidence (Masked)",
                "```json",
                masked_evidence,
                "```",
                "",
                "#### Auto-Verified Patch (`diff`)",
                "```diff",
                item.verification.unified_diff.rstrip(),
                "```",
            ]
        )

    return "\n".join(lines) + "\n"


def run_security_gate(
    repo_dir: Path,
    base_ref: str = "origin/main",
    target_file: Optional[str] = None,
    offline_fallback: bool = False,
    report_path: Path = Path("gate_report.md"),
) -> int:
    t0 = time.perf_counter()
    routes = scan_repository(repo_dir=repo_dir, base_ref=base_ref, target_file=target_file)
    candidate_routes = [r for r in routes if r.route_path not in SKIPPED_PATHS]

    findings: List[RouteFinding] = []
    if offline_fallback:
        provider = "offline-fallback (deterministic)"
    else:
        env_model = os.environ.get("LLM_MODEL", "").strip()
        env_base = os.environ.get("LLM_BASE_URL", "").strip()
        provider = (
            format_model_provider(model=env_model, base_url=env_base)
            if env_model and env_base
            else "configured-llm"
        )

    for route in candidate_routes:
        analysis = analyze_route(route, offline_fallback=offline_fallback)
        provider = analysis.model_provider
        verification = verify_route_in_sandbox(repo_dir=repo_dir, route=route, analysis=analysis)
        findings.append(RouteFinding(route=route, analysis=analysis, verification=verification))

    elapsed = time.perf_counter() - t0
    report_md = _render_report(findings=findings, elapsed_seconds=elapsed, model_provider=provider)
    report_path.write_text(report_md, encoding="utf-8")

    any_confirmed = any(f.verification.exploit_confirmed for f in findings)
    return 1 if any_confirmed else 0


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the BOLA/CWE-639 live security verification gate.")
    parser.add_argument("--repo-dir", default=".", help="Path to the FastAPI repository.")
    parser.add_argument("--base-ref", default="origin/main", help="Git base ref for diff scanning.")
    parser.add_argument("--target-file", default=None, help="Fallback Python file to scan directly.")
    parser.add_argument(
        "--offline-fallback",
        action="store_true",
        help="Use deterministic offline analyzer instead of calling an external LLM API.",
    )
    parser.add_argument("--report-path", default="gate_report.md", help="Output path for Markdown report.")
    args = parser.parse_args()

    exit_code = run_security_gate(
        repo_dir=Path(args.repo_dir),
        base_ref=args.base_ref,
        target_file=args.target_file,
        offline_fallback=args.offline_fallback,
        report_path=Path(args.report_path),
    )
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
