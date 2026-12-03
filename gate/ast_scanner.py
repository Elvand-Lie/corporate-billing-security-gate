"""Static AST scanner for extracting newly added or modified FastAPI routes."""

from __future__ import annotations

import argparse
import ast
import json
import re
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

HTTP_METHODS = {"get", "post", "put", "patch", "delete", "options", "head"}
HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


@dataclass
class RouteSlice:
    file_path: str
    function_name: str
    http_method: str
    route_path: str
    start_line: int
    end_line: int
    source_code: str


def _parse_git_diff_changed_lines(repo_dir: Path, base_ref: str) -> Dict[str, Set[int]]:
    """Return a map of relative .py file paths to added/modified line numbers."""
    cmd = ["git", "diff", "-U0", f"{base_ref}...HEAD", "--", "*.py"]
    proc = subprocess.run(
        cmd,
        cwd=str(repo_dir),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        proc = subprocess.run(
            ["git", "diff", "-U0", "HEAD", "--", "*.py"],
            cwd=str(repo_dir),
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            return {}

    changed: Dict[str, Set[int]] = {}
    current_file: Optional[str] = None
    for line in proc.stdout.splitlines():
        if line.startswith("+++ b/"):
            current_file = line[6:].strip()
            changed.setdefault(current_file, set())
        elif line.startswith("@@ ") and current_file:
            match = HUNK_RE.match(line)
            if match:
                start = int(match.group(1))
                count = int(match.group(2)) if match.group(2) is not None else 1
                if count > 0:
                    changed[current_file].update(range(start, start + count))
    return changed


def _extract_route_decorator(
    decorator: ast.expr,
) -> Optional[Tuple[str, str]]:
    """Return (HTTP_METHOD, route_path) if decorator is a FastAPI route decorator."""
    if not isinstance(decorator, ast.Call):
        return None
    func = decorator.func
    if not isinstance(func, ast.Attribute):
        return None

    attr = func.attr.lower()
    route_path: Optional[str] = None
    if decorator.args and isinstance(decorator.args[0], ast.Constant) and isinstance(decorator.args[0].value, str):
        route_path = decorator.args[0].value
    else:
        for kw in decorator.keywords:
            if kw.arg == "path" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                route_path = kw.value.value
                break

    if route_path is None:
        return None

    if attr in HTTP_METHODS:
        return attr.upper(), route_path

    if attr == "api_route":
        methods = ["GET"]
        for kw in decorator.keywords:
            if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple, ast.Set)):
                parsed = [
                    elt.value.upper()
                    for elt in kw.value.elts
                    if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
                ]
                if parsed:
                    methods = parsed
        return methods[0], route_path

    return None


def extract_routes_from_file(
    file_path: Path,
    repo_dir: Path,
    changed_lines: Optional[Set[int]] = None,
) -> List[RouteSlice]:
    """Parse a Python file with ast and extract FastAPI route handler functions."""
    source_text = file_path.read_text(encoding="utf-8")
    source_lines = source_text.splitlines()
    tree = ast.parse(source_text, filename=str(file_path))

    rel_path = str(file_path.resolve().relative_to(repo_dir.resolve()))
    routes: List[RouteSlice] = []

    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if not node.decorator_list:
            continue

        matched_route: Optional[Tuple[str, str]] = None
        for dec in node.decorator_list:
            matched_route = _extract_route_decorator(dec)
            if matched_route is not None:
                break

        if matched_route is None:
            continue

        start_line = min(d.lineno for d in node.decorator_list)
        end_line = node.end_lineno or node.lineno

        if changed_lines is not None:
            node_lines = set(range(start_line, end_line + 1))
            if not (node_lines & changed_lines):
                continue

        snippet = "\n".join(source_lines[start_line - 1 : end_line])
        method, path = matched_route
        routes.append(
            RouteSlice(
                file_path=rel_path,
                function_name=node.name,
                http_method=method,
                route_path=path,
                start_line=start_line,
                end_line=end_line,
                source_code=snippet,
            )
        )

    routes.sort(key=lambda r: r.start_line)
    return routes


def scan_repository(
    repo_dir: Path,
    base_ref: str = "origin/main",
    target_file: Optional[str] = None,
) -> List[RouteSlice]:
    """Scan either a specific target file or git diff against base_ref."""
    repo_dir = repo_dir.resolve()
    if target_file:
        target_path = Path(target_file)
        if not target_path.is_absolute():
            target_path = repo_dir / target_path
        if not target_path.exists():
            raise FileNotFoundError(f"Target file not found: {target_path}")
        return extract_routes_from_file(target_path, repo_dir=repo_dir, changed_lines=None)

    changed_map = _parse_git_diff_changed_lines(repo_dir, base_ref=base_ref)
    results: List[RouteSlice] = []
    for rel_path, lines in changed_map.items():
        full_path = repo_dir / rel_path
        if full_path.exists() and full_path.suffix == ".py":
            results.extend(extract_routes_from_file(full_path, repo_dir=repo_dir, changed_lines=lines))
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description="Extract FastAPI routes using Python AST.")
    parser.add_argument("--repo-dir", default=".", help="Path to target repository.")
    parser.add_argument("--base-ref", default="origin/main", help="Git base ref for diff scanning.")
    parser.add_argument("--target-file", default=None, help="Optional Python file to scan directly.")
    args = parser.parse_args()

    routes = scan_repository(
        repo_dir=Path(args.repo_dir),
        base_ref=args.base_ref,
        target_file=args.target_file,
    )
    print(json.dumps([asdict(r) for r in routes], indent=2))


if __name__ == "__main__":
    main()
