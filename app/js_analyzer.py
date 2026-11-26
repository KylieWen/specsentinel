"""Explicitly heuristic JavaScript/TypeScript lexical scanner.

This is not a parser or a proof of exploitability. Comments and string bodies
are masked before pattern matching, preserving line/column coordinates.
"""
from __future__ import annotations

import hashlib
import re
from typing import Any

from .models import Finding, VirtualFile

_ROUTE_RE = re.compile(r"\b(?:app|router|server)\s*\.\s*(get|post|put|patch|delete|use)\s*\(", re.I)
_AUTH_RE = re.compile(r"\b(?:requireAuth|requireRole|requirePermission|isAuthenticated|ensureAdmin|authorize|currentUser|req\.user|passport\.authenticate)\b", re.I)
_MUTATION_RE = re.compile(r"\bawait\s+[\w$.]+\s*\.\s*(?:delete|update|remove|destroy|save|create|bulkWrite|bulkDelete)\s*\(", re.I)


def mask_non_code(source: str, *, mask_strings: bool = True) -> str:
    """Mask comments and optionally string bodies while preserving coordinates."""
    chars = list(source)

    def blank(index: int) -> None:
        if chars[index] != "\n":
            chars[index] = " "

    def scan_string(index: int, quote: str) -> int:
        index += 1
        while index < len(chars):
            ch = chars[index]
            if ch == "\\":
                blank(index)
                if index + 1 < len(chars) and chars[index + 1] != "\n":
                    blank(index + 1)
                index += 2
                continue
            if ch == quote:
                return index + 1
            if mask_strings:
                blank(index)
            index += 1
        return index

    def scan_template(index: int) -> int:
        index += 1
        while index < len(chars):
            ch = chars[index]
            if ch == "\\":
                blank(index)
                if index + 1 < len(chars) and chars[index + 1] != "\n":
                    blank(index + 1)
                index += 2
                continue
            if ch == "`":
                return index + 1
            if ch == "$" and index + 1 < len(chars) and chars[index + 1] == "{":
                index = scan_code(index + 2, stop_on_brace=True)
                continue
            if mask_strings:
                blank(index)
            index += 1
        return index

    def scan_code(index: int, stop_on_brace: bool = False) -> int:
        depth = 0
        while index < len(chars):
            ch = chars[index]
            nxt = chars[index + 1] if index + 1 < len(chars) else ""
            if stop_on_brace and ch == "}" and depth == 0:
                return index + 1
            if ch == "{":
                depth += 1
            elif ch == "}" and depth:
                depth -= 1
            if ch in {"'", '"'}:
                index = scan_string(index, ch)
                continue
            if ch == "`":
                index = scan_template(index)
                continue
            if ch == "/" and nxt == "/":
                blank(index)
                blank(index + 1)
                index += 2
                while index < len(chars) and chars[index] != "\n":
                    blank(index)
                    index += 1
                continue
            if ch == "/" and nxt == "*":
                blank(index)
                blank(index + 1)
                index += 2
                while index < len(chars):
                    if chars[index] == "*" and index + 1 < len(chars) and chars[index + 1] == "/":
                        blank(index)
                        blank(index + 1)
                        index += 2
                        break
                    blank(index)
                    index += 1
                continue
            index += 1
        return index

    scan_code(0)
    return "".join(chars)


def _id(vf: VirtualFile, category: str, line: int, title: str) -> str:
    digest = hashlib.sha256(f"{vf.path}|{line}|{category}|{title}".encode()).hexdigest()[:10]
    return f"js-{digest}"


def _route_window(lines: list[str], start: int, next_route: int) -> list[str]:
    depth = 0
    opened = False
    for index in range(start, next_route):
        for ch in lines[index]:
            if ch == "{":
                depth += 1
                opened = True
            elif ch == "}" and opened:
                depth -= 1
                if depth == 0:
                    return lines[start:index + 1]
    return lines[start:next_route]


def analyze_javascript(vf: VirtualFile) -> tuple[list[Finding], list[dict[str, Any]]]:
    code = mask_non_code(vf.text)
    lines = code.splitlines()
    original = vf.text.splitlines()
    findings: list[Finding] = []
    seen: set[tuple[str, int, str]] = set()

    def add(index: int, *, title: str, severity: str, category: str, confidence: str,
            message: str, recommendation: str, cwe: str = "", evidence: str | None = None) -> None:
        actual = vf.actual_line(index + 1)
        key = (category, actual, title)
        if key in seen:
            return
        seen.add(key)
        excerpt = (evidence or (original[index] if index < len(original) else code[index])).strip()[:240]
        findings.append(Finding(
            id=_id(vf, category, actual, title), title=title, severity=severity,
            category=category, confidence=confidence, analyzer="js_ts_lexical",
            file=vf.path, line=actual, column=1, evidence=excerpt,
            message=message, recommendation=recommendation, cwe=cwe,
        ))

    # Imports are checked without comments while preserving module strings.
    import_source = mask_non_code(vf.text, mask_strings=False)
    imports_child_process = bool(re.search(r"(?:require\s*\(\s*['\"]child_process['\"]|from\s+['\"](?:node:)?child_process['\"])", import_source))

    for index, line in enumerate(lines):
        if re.search(r"(?:^|[^\w$.])eval\s*\(", line):
            add(index, title="eval executes a string as JavaScript", severity="critical", category="dangerous_api", confidence="high",
                message="The lexical scan found eval(...). Attacker-controlled text can become executable code.",
                recommendation="Remove eval. Parse structured data with JSON.parse and validate it, or use a fixed dispatch table.", cwe="CWE-95")
        if re.search(r"\bnew\s+Function\s*\(", line):
            add(index, title="Function constructor creates code from strings", severity="critical", category="dangerous_api", confidence="high",
                message="The Function constructor compiles string input into executable code.",
                recommendation="Use a fixed callback or switch/dispatch table instead of generated source.", cwe="CWE-95")
        if imports_child_process and re.search(r"\b(?:exec|execSync)\s*\(", line):
            add(index, title="child_process exec invokes a command shell", severity="critical", category="dangerous_api", confidence="high",
                message="exec/execSync runs a shell command. Interpolated or concatenated input can inject commands.",
                recommendation="Use execFile/spawn with an argument array and shell:false; validate every argument.", cwe="CWE-78")
        if re.search(r"\bspawn(?:Sync)?\s*\([^\n]*\bshell\s*:\s*true\b", line):
            add(index, title="Process spawn explicitly enables shell mode", severity="high", category="dangerous_api", confidence="high",
                message="shell:true exposes spawned arguments to shell interpretation.",
                recommendation="Set shell:false and pass arguments separately; allowlist external programs.", cwe="CWE-78")
        if re.search(r"\.\s*innerHTML\s*=", line) and not re.search(r"\.\s*textContent\s*=", line):
            add(index, title="Untrusted markup may be assigned to innerHTML", severity="high", category="dangerous_api", confidence="medium",
                message="Assigning dynamic values to innerHTML can create DOM XSS when input or remote data is not sanitized.",
                recommendation="Use textContent for text. If HTML is required, sanitize with a maintained context-aware allowlist sanitizer.", cwe="CWE-79")
        if re.search(r"\bdocument\s*\.\s*write(?:ln)?\s*\(", line):
            add(index, title="document.write injects executable markup", severity="high", category="dangerous_api", confidence="medium",
                message="Dynamic document.write output can execute scripts or alter the page unexpectedly.",
                recommendation="Build DOM nodes and assign textContent instead of writing HTML strings.", cwe="CWE-79")
        if "dangerouslySetInnerHTML" in line and "__html" in line:
            add(index, title="React bypasses escaping with dangerouslySetInnerHTML", severity="high", category="dangerous_api", confidence="medium",
                message="The __html path deliberately bypasses React escaping.",
                recommendation="Render text as children or sanitize HTML with a maintained allowlist sanitizer.", cwe="CWE-79")
        if re.search(r"\breq\s*\.\s*(?:body|query|params|headers)\b", line):
            if re.search(r"\b(?:query|execute|executemany|raw)\s*\(", line) and ("+" in line or re.search(r"\$\{", original[index] if index < len(original) else "")):
                add(index, title="Request data is concatenated into a database query", severity="high", category="input_validation", confidence="medium",
                    message="The scan found request data and query concatenation on the same line. Parameter binding was not evident.",
                    recommendation="Use a parameterized query API and validate request types and allowed fields.", cwe="CWE-89")
            if re.search(r"\b(?:exec|execSync|spawn)\s*\(", line) and ("+" in line or "${" in (original[index] if index < len(original) else "")):
                add(index, title="Request data is concatenated into a process command", severity="critical", category="input_validation", confidence="medium",
                    message="Request input reaches a shell-capable process call through concatenation.",
                    recommendation="Use execFile/spawn with separate arguments, shell:false, and strict allowlists.", cwe="CWE-78")
            if re.search(r"\b(?:readFile|writeFile|unlink|createReadStream)\s*\(", line) and ("+" in line or "${" in (original[index] if index < len(original) else "")):
                add(index, title="Request data forms a filesystem path", severity="medium", category="input_validation", confidence="low",
                    message="A request-derived path is concatenated into a filesystem call without visible containment checks.",
                    recommendation="Resolve the path against a fixed root and reject absolute paths and traversal; validate allowed extensions.", cwe="CWE-22")

    # Local route-window heuristic; intentionally does not claim full framework
    # or middleware awareness.
    route_indices = [i for i, line in enumerate(lines) if _ROUTE_RE.search(line)]
    for pos, start in enumerate(route_indices):
        next_route = route_indices[pos + 1] if pos + 1 < len(route_indices) else len(lines)
        window = _route_window(lines, start, next_route)
        method = _ROUTE_RE.search(window[0]).group(1).lower()  # type: ignore[union-attr]
        if method not in {"post", "put", "patch", "delete"}:
            continue
        has_mutation = any(_MUTATION_RE.search(line) for line in window)
        has_auth = any(_AUTH_RE.search(line) for line in window)
        if has_mutation and not has_auth:
            mutation_index = next(i for i in range(1, len(window)) if _MUTATION_RE.search(window[i]))
            add(start + mutation_index, title="Async mutating route lacks a visible auth guard", severity="high", category="async_permission", confidence="low",
                message="A route-local lexical window contains an awaited mutation but no recognizable auth middleware or req.user check.",
                recommendation="Add framework authentication and object-level authorization middleware before the mutation. Verify app-level middleware manually.", cwe="CWE-862")

    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    category_order = {"dangerous_api": 0, "input_validation": 1, "async_permission": 2, "analysis_gap": 3}
    findings.sort(key=lambda f: (severity_order[f.severity], category_order.get(f.category, 9), f.file, f.line, f.id))
    return findings, []
