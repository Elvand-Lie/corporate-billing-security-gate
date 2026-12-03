"""Ephemeral localhost uvicorn sandbox runner for live BOLA and patch verification."""

from __future__ import annotations

import difflib
import json
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

import httpx

from gate.ast_scanner import RouteSlice
from gate.llm_client import AnalysisResult

VICTIM_OWNER_ID = "user_a"
VICTIM_NIK = "3273011205950001"
VICTIM_TOKEN = "token_user_a"


@dataclass
class SandboxVerificationResult:
    exploit_confirmed: bool
    exploit_status_code: int
    exploit_response_body: str
    patch_blocks_exploit: bool
    patched_attacker_status_code: Optional[int]
    legit_access_preserved: bool
    patched_legit_status_code: Optional[int]
    unified_diff: str


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _start_uvicorn(work_dir: Path, port: int) -> subprocess.Popen:
    cmd = [
        sys.executable,
        "-m",
        "uvicorn",
        "app.main:app",
        "--host",
        "127.0.0.1",
        "--port",
        str(port),
        "--log-level",
        "warning",
    ]
    return subprocess.Popen(
        cmd,
        cwd=str(work_dir),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def _stop_process(proc: Optional[subprocess.Popen]) -> None:
    if proc is None:
        return
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def _wait_for_health(port: int, timeout_seconds: float = 10.0) -> None:
    deadline = time.monotonic() + timeout_seconds
    url = f"http://127.0.0.1:{port}/health"
    last_error: Optional[Exception] = None
    with httpx.Client(timeout=1.5) as client:
        while time.monotonic() < deadline:
            try:
                resp = client.get(url)
                if resp.status_code == 200:
                    return
            except Exception as exc:  # noqa: BLE001
                last_error = exc
            time.sleep(0.1)
    raise RuntimeError(f"Ephemeral server failed to become healthy at {url}: {last_error}")


def _fire_request(port: int, method: str, path: str, bearer_token: str) -> httpx.Response:
    if not path.startswith("/"):
        path = "/" + path
    url = f"http://127.0.0.1:{port}{path}"
    with httpx.Client(timeout=5.0) as client:
        return client.request(
            method=method.upper(),
            url=url,
            headers={"Authorization": f"Bearer {bearer_token}"},
        )


def _is_victim_data_leaked(response: httpx.Response, victim_id: str) -> bool:
    """Deterministic oracle: HTTP 200 AND response contains victim owner_id or NIK."""
    if response.status_code != 200:
        return False

    body_text = response.text
    if VICTIM_NIK in body_text:
        return True

    try:
        payload = response.json()
    except json.JSONDecodeError:
        return victim_id in body_text

    if isinstance(payload, dict) and payload.get("owner_id") == victim_id:
        return True

    return victim_id in body_text and "invoice" in body_text.lower()


def _apply_patch_to_file(file_path: Path, route: RouteSlice, patched_code: str) -> str:
    """Replace the vulnerable function slice in-place and return a unified diff."""
    original_text = file_path.read_text(encoding="utf-8")
    original_lines = original_text.splitlines(keepends=True)

    replacement_lines = [line + "\n" for line in patched_code.strip("\n").splitlines()]
    updated_lines = (
        original_lines[: route.start_line - 1]
        + replacement_lines
        + original_lines[route.end_line :]
    )
    updated_text = "".join(updated_lines)

    if "HTTPException" in patched_code and "HTTPException" not in original_text:
        if "from fastapi import " in updated_text:
            updated_text = updated_text.replace(
                "from fastapi import ",
                "from fastapi import HTTPException, ",
                1,
            )
        else:
            updated_text = "from fastapi import HTTPException\n" + updated_text

    file_path.write_text(updated_text, encoding="utf-8")

    diff = difflib.unified_diff(
        original_text.splitlines(keepends=True),
        updated_text.splitlines(keepends=True),
        fromfile=f"a/{route.file_path}",
        tofile=f"b/{route.file_path}",
    )
    return "".join(diff)


def verify_route_in_sandbox(
    repo_dir: Path,
    route: RouteSlice,
    analysis: AnalysisResult,
) -> SandboxVerificationResult:
    """Run live exploit verification and, if confirmed, verify the suggested patch."""
    repo_dir = repo_dir.resolve()
    req = analysis.exploit_request

    port_a = _find_free_port()
    proc_a: Optional[subprocess.Popen] = None
    try:
        proc_a = _start_uvicorn(repo_dir, port_a)
        _wait_for_health(port_a)
        probe_resp = _fire_request(
            port=port_a,
            method=req.method,
            path=req.path,
            bearer_token=req.attacker_token,
        )
    finally:
        _stop_process(proc_a)

    exploit_confirmed = _is_victim_data_leaked(probe_resp, victim_id=req.victim_id)
    if not exploit_confirmed:
        return SandboxVerificationResult(
            exploit_confirmed=False,
            exploit_status_code=probe_resp.status_code,
            exploit_response_body=probe_resp.text,
            patch_blocks_exploit=False,
            patched_attacker_status_code=None,
            legit_access_preserved=False,
            patched_legit_status_code=None,
            unified_diff="",
        )

    with tempfile.TemporaryDirectory(prefix="bola_gate_patch_") as tmp_dir:
        tmp_repo = Path(tmp_dir) / "repo"
        shutil.copytree(
            repo_dir,
            tmp_repo,
            ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache", ".venv", "venv"),
        )

        target_file = tmp_repo / route.file_path
        unified_diff = _apply_patch_to_file(
            file_path=target_file,
            route=route,
            patched_code=analysis.patched_function_code,
        )

        port_b = _find_free_port()
        proc_b: Optional[subprocess.Popen] = None
        try:
            proc_b = _start_uvicorn(tmp_repo, port_b)
            _wait_for_health(port_b)
            patched_attacker_resp = _fire_request(
                port=port_b,
                method=req.method,
                path=req.path,
                bearer_token=req.attacker_token,
            )
            patched_legit_resp = _fire_request(
                port=port_b,
                method=req.method,
                path=req.path,
                bearer_token=VICTIM_TOKEN,
            )
        finally:
            _stop_process(proc_b)

    patch_blocks = patched_attacker_resp.status_code == analysis.expected_safe_status
    legit_preserved = patched_legit_resp.status_code == 200

    return SandboxVerificationResult(
        exploit_confirmed=True,
        exploit_status_code=probe_resp.status_code,
        exploit_response_body=probe_resp.text,
        patch_blocks_exploit=patch_blocks,
        patched_attacker_status_code=patched_attacker_resp.status_code,
        legit_access_preserved=legit_preserved,
        patched_legit_status_code=patched_legit_resp.status_code,
        unified_diff=unified_diff,
    )
