"""Conservative Python AST checks.

Input is parsed only. It is never imported, compiled to bytecode, evaluated, or
executed. Findings describe source patterns, not proof of exploitability.
"""
from __future__ import annotations

import ast
import hashlib
import re
from typing import Any, Iterable

from .models import Finding, VirtualFile

_CATEGORY_ORDER = {"dangerous_api": 0, "input_validation": 1, "async_permission": 2, "dependency": 3, "analysis_gap": 4}
_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _name(node: ast.AST | None) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _terminal(name: str) -> str:
    return name.rsplit(".", 1)[-1]


def _dotted_calls(tree: ast.AST) -> Iterable[tuple[ast.Call, str]]:
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            yield node, _name(node.func)


def _id(vf: VirtualFile, category: str, node: ast.AST, title: str) -> str:
    line = vf.actual_line(getattr(node, "lineno", 1))
    column = getattr(node, "col_offset", 0)
    digest = hashlib.sha256(f"{vf.path}|{line}|{column}|{category}|{title}".encode()).hexdigest()[:10]
    return f"py-{digest}"


def _finding(vf: VirtualFile, source: str, node: ast.AST, *, title: str, severity: str,
             category: str, confidence: str, message: str, recommendation: str,
             cwe: str = "", patch_key: str = "") -> Finding:
    line = getattr(node, "lineno", 1)
    column = getattr(node, "col_offset", 0)
    segment = ast.get_source_segment(source, node)
    if not segment:
        lines = source.splitlines()
        segment = lines[line - 1].strip() if 0 < line <= len(lines) else ""
    evidence = segment.splitlines()[0][:240] if segment else ""
    return Finding(
        id=_id(vf, category, node, title), title=title, severity=severity,
        category=category, confidence=confidence, analyzer="python_ast",
        file=vf.path, line=vf.actual_line(line), column=column + 1,
        evidence=evidence, message=message, recommendation=recommendation,
        cwe=cwe, patch_key=patch_key,
    )


def _is_literal(node: ast.AST) -> bool:
    try:
        ast.literal_eval(node)
        return True
    except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
        return False


def _route_info(node: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[bool, set[str]]:
    decorators = [_name(d.func if isinstance(d, ast.Call) else d).lower() for d in node.decorator_list]
    is_route = any(any(mark in d for mark in ("route", "get", "post", "put", "patch", "delete", "api_view")) for d in decorators)
    tainted: set[str] = set()
    if is_route:
        tainted.add("request")
        args = list(node.args.posonlyargs) + list(node.args.args) + list(node.args.kwonlyargs)
        for arg in args:
            if arg.arg not in {"self", "cls", "request", "response"}:
                tainted.add(arg.arg)
    for child in ast.walk(node):
        if isinstance(child, (ast.Assign, ast.AnnAssign)):
            value = child.value
            targets = child.targets if isinstance(child, ast.Assign) else [child.target]
            source_name = _name(value.func) if isinstance(value, ast.Call) else _name(value)
            if source_name and any(x in source_name.lower() for x in ("request.args", "request.form", "request.json", "request.values", "request.data", "request.files", "request.cookies", "request.environ", "request.get_json", "request.get_data")):
                for target in targets:
                    for item in ast.walk(target):
                        if isinstance(item, ast.Name) and isinstance(item.ctx, ast.Store):
                            tainted.add(item.id)
    return is_route, tainted


def _contains_taint(node: ast.AST, tainted: set[str]) -> bool:
    return any(isinstance(child, ast.Name) and child.id in tainted for child in ast.walk(node))


def _validated_expression(node: ast.AST, tainted: set[str]) -> bool:
    for child in ast.walk(node):
        if isinstance(child, ast.Call):
            called = _name(child.func).lower()
            if _terminal(called) in {"int", "float"}:
                return True
            if any(mark in called for mark in ("validate", "sanitize", "escape", "allowlist", "permit", "parse_")):
                return True
        if isinstance(child, ast.Name) and any(mark in child.id.lower() for mark in ("validated_", "safe_", "allowed_", "trusted_")):
            return True
    # Explicit equality/membership guard in the argument is weak but local.
    if isinstance(node, ast.Compare):
        return True
    return False


def _sink_kind(name: str) -> str:
    lower = name.lower()
    if lower in {"eval", "exec", "compile", "os.system", "os.popen"}:
        return "code_or_command"
    if lower.startswith("subprocess.") and _terminal(lower) in {"run", "call", "check_call", "check_output", "popen"}:
        return "command"
    if lower in {"pickle.load", "pickle.loads", "marshal.load", "marshal.loads"}:
        return "deserialization"
    if lower.endswith(("yaml.load", "yaml.unsafe_load", "yaml.full_load")):
        return "deserialization"
    if lower.endswith((".execute", ".executemany", ".raw")) and _terminal(lower) in {"execute", "executemany", "raw"}:
        return "sql"
    if lower in {"open", "io.open", "send_file", "fileresponse"}:
        return "file"
    return ""


def analyze_python(vf: VirtualFile) -> tuple[list[Finding], list[dict[str, Any]]]:
    source = vf.text
    try:
        tree = ast.parse(source, filename=vf.path)
    except (SyntaxError, ValueError, RecursionError) as exc:
        line = getattr(exc, "lineno", 1) or 1
        # Diff hunk fragments can be syntactically incomplete; report one gap,
        # never a speculative vulnerability.
        fake = ast.Constant(value=None)
        fake.lineno = line
        fake.col_offset = max(0, (getattr(exc, "offset", 1) or 1) - 1)
        finding = _finding(
            vf, source, fake, title="Python AST analysis incomplete",
            severity="low", category="analysis_gap", confidence="high",
            message="The supplied Python fragment could not be parsed, so no AST security conclusion is available for it.",
            recommendation="Provide the complete changed function or use snippet mode with a complete source file.",
            cwe="",
        )
        return [finding], []

    findings: list[Finding] = []
    candidates: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str]] = set()
    routes = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    route_taints = {id(route): _route_info(route)[1] for route in routes}

    def add(f: Finding, candidate: dict[str, Any] | None = None) -> None:
        key = (f.category, f.line, f.title)
        if key not in seen:
            seen.add(key)
            findings.append(f)
        if candidate and f.patch_key:
            candidates.append(candidate)

    for call, name in _dotted_calls(tree):
        lower = name.lower()
        terminal = _terminal(lower)
        if lower in {"eval", "exec", "compile"}:
            title = f"Dynamic {terminal.upper()} can execute submitted code"
            f = _finding(vf, source, call, title=title, severity="critical", category="dangerous_api",
                         confidence="high", message=f"{name} evaluates source text at runtime. If any argument is attacker-controlled this becomes code execution.",
                         recommendation="Replace dynamic execution with a fixed operation. For literal data only, ast.literal_eval is a constrained alternative.",
                         cwe="CWE-95", patch_key="eval-literal" if lower == "eval" and call.args and _is_literal(call.args[0]) else "")
            candidate = None
            if f.patch_key:
                start = call.lineno
                end = getattr(call, "end_lineno", call.lineno)
                before = ast.get_source_segment(source, call) or ""
                arg = ast.get_source_segment(source, call.args[0]) or ""
                after = before.replace("eval", "ast.literal_eval", 1)
                candidate = {"finding_id": f.id, "start_line": start, "end_line": end, "before": before,
                             "after": after, "title": "Use ast.literal_eval for a literal expression",
                             "notes": "Only valid when the expression is a literal; this intentionally narrows behavior. Add `import ast` if absent.", "patch_key": "eval-literal"}
            add(f, candidate)
        elif lower in {"os.system", "os.popen"}:
            add(_finding(vf, source, call, title=f"{name} invokes a command shell", severity="critical", category="dangerous_api",
                         confidence="high", message="A shell command is assembled and executed. User-controlled text can inject additional commands.",
                         recommendation="Use subprocess.run with an argument list and shell=False, plus an allowlist of operations.", cwe="CWE-78"))
        elif lower.startswith("subprocess.") and terminal in {"run", "call", "check_call", "check_output", "popen"}:
            shell_true = any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in call.keywords)
            if shell_true:
                first_list = bool(call.args and isinstance(call.args[0], (ast.List, ast.Tuple)))
                f = _finding(vf, source, call, title="subprocess explicitly enables a shell", severity="high", category="dangerous_api",
                             confidence="high", message="shell=True routes arguments through a command shell and increases command-injection exposure.",
                             recommendation="Keep shell=False and pass a list of arguments. Validate values against an allowlist.", cwe="CWE-78",
                             patch_key="shell-list" if first_list else "")
                candidate = None
                if first_list:
                    before = ast.get_source_segment(source, call) or ""
                    after = re.sub(r",\s*shell\s*=\s*True", "", before)
                    after = re.sub(r"shell\s*=\s*True\s*,\s*", "", after)
                    if after == before:
                        after = re.sub(r"shell\s*=\s*True", "shell=False", before)
                    candidate = {"finding_id": f.id, "start_line": call.lineno, "end_line": getattr(call, "end_lineno", call.lineno),
                                 "before": before, "after": after, "title": "Disable shell mode for an argument list",
                                 "notes": "Argument-list execution avoids shell metacharacter interpretation; review argument trust separately.", "patch_key": "shell-list"}
                add(f, candidate)
        elif lower in {"pickle.load", "pickle.loads", "marshal.load", "marshal.loads"}:
            add(_finding(vf, source, call, title="Unsafe object deserialization", severity="high", category="dangerous_api",
                         confidence="high", message=f"{name} may reconstruct attacker-chosen Python objects and execute reducers during loading.",
                         recommendation="Use a non-executable format such as JSON and validate its schema. Do not deserialize untrusted pickle/marshal data.", cwe="CWE-502"))
        elif lower.endswith(("yaml.load", "yaml.unsafe_load", "yaml.full_load")):
            safe_loader = any(k.arg in {"Loader", "loader"} and isinstance(k.value, ast.Name) and k.value.id in {"SafeLoader", "CSafeLoader"} for k in call.keywords)
            if not safe_loader and len(call.args) <= 1:
                f = _finding(vf, source, call, title="YAML loader permits unsafe object construction", severity="high", category="dangerous_api",
                             confidence="high" if lower.endswith(("unsafe_load", "full_load")) else "medium",
                             message="Unsafe YAML loaders can instantiate Python objects. PyYAML behavior depends on the installed version and loader.",
                             recommendation="Use yaml.safe_load with SafeLoader and validate the resulting data shape.", cwe="CWE-502", patch_key="yaml-safe")
                before = ast.get_source_segment(source, call) or ""
                after = re.sub(r"\byaml\.(unsafe_load|full_load|load)\b", "yaml.safe_load", before, count=1)
                loader_removed = re.sub(r",\s*(Loader|loader)\s*=\s*(UnsafeLoader|FullLoader|Loader)", "", after)
                after = loader_removed
                add(f, {"finding_id": f.id, "start_line": call.lineno, "end_line": getattr(call, "end_lineno", call.lineno),
                        "before": before, "after": after, "title": "Use yaml.safe_load",
                        "notes": "SafeLoader rejects arbitrary Python object tags; accepted document shapes may intentionally become narrower.", "patch_key": "yaml-safe"})
        elif lower.startswith(("requests.", "httpx.", "session.")) and terminal in {"get", "post", "put", "patch", "delete", "request"}:
            disable_verify = any(k.arg == "verify" and isinstance(k.value, ast.Constant) and k.value.value is False for k in call.keywords)
            if disable_verify:
                f = _finding(vf, source, call, title="TLS certificate verification is disabled", severity="high", category="dangerous_api",
                             confidence="high", message="verify=False permits man-in-the-middle interception of credentials and response data.",
                             recommendation="Remove verify=False. Configure a trusted CA bundle explicitly if a private CA is required.", cwe="CWE-295", patch_key="verify-tls")
                before = ast.get_source_segment(source, call) or ""
                after = re.sub(r",\s*verify\s*=\s*False", "", before)
                after = re.sub(r"verify\s*=\s*False\s*,\s*", "", after)
                if after == before:
                    after = re.sub(r"verify\s*=\s*False", "verify=True", before)
                add(f, {"finding_id": f.id, "start_line": call.lineno, "end_line": getattr(call, "end_lineno", call.lineno),
                        "before": before, "after": after, "title": "Restore TLS certificate verification",
                        "notes": "This restores normal certificate checks; private CA deployments need an explicit CA bundle.", "patch_key": "verify-tls"})

    # Route-to-sink data flow, using names only (no value execution).
    for route in routes:
        tainted = route_taints[id(route)]
        if not tainted:
            continue
        for call in [n for n in ast.walk(route) if isinstance(n, ast.Call)]:
            kind = _sink_kind(_name(call.func))
            if not kind or not call.args:
                continue
            argument = call.args[0]
            if not _contains_taint(argument, tainted) or _validated_expression(argument, tainted):
                continue
            # Avoid reclassifying literal-only dangerous API findings.
            add(_finding(vf, source, call, title=f"Route input reaches a {kind} sink without local validation",
                         severity="high" if kind in {"code_or_command", "command", "deserialization", "sql"} else "medium",
                         category="input_validation", confidence="medium",
                         message=f"A route parameter or request-derived name is used directly in {kind} handling. The analyzer found no local conversion, validator, or allowlist.",
                         recommendation="Validate type, length, format, and allowed values at the boundary; use parameterized queries or fixed command argument lists.",
                         cwe={"sql": "CWE-89", "file": "CWE-22", "command": "CWE-78", "code_or_command": "CWE-94", "deserialization": "CWE-502"}[kind]))

    # Async permission heuristic: only mutating route methods and recognizable
    # persistence calls. Authentication may be decorator-based or an explicit guard.
    for route in routes:
        if not isinstance(route, ast.AsyncFunctionDef):
            continue
        decorator_names = " ".join(_name(d.func if isinstance(d, ast.Call) else d).lower() for d in route.decorator_list)
        decorator_source = " ".join(ast.dump(d).lower() for d in route.decorator_list)
        is_mutating_route = any(mark in decorator_names for mark in ("post", "put", "patch", "delete"))
        if not is_mutating_route:
            continue
        defaults = list(route.args.defaults) + [value for value in route.args.kw_defaults if value is not None]
        auth_source = decorator_source + " " + " ".join(ast.dump(value).lower() for value in defaults)
        auth_marks = ("login_required", "jwt_required", "require_admin", "require_user", "require_role", "require_permission", "authorize", "is_admin", "current_user", "permission_required")
        has_auth = any(mark in auth_source for mark in auth_marks)
        if not has_auth:
            for node in ast.walk(route):
                if isinstance(node, ast.If) and any(mark in ast.dump(node.test).lower() for mark in ("current_user", "permission", "authorize", "is_admin", "role", "owner_id")):
                    has_auth = True
                    break
        if has_auth:
            continue
        for node in ast.walk(route):
            if isinstance(node, ast.Await) and isinstance(node.value, ast.Call):
                called = _name(node.value.func).lower()
                if _terminal(called) in {"delete", "update", "remove", "destroy", "save", "create", "commit", "bulk_write", "bulk_delete"}:
                    add(_finding(vf, source, node.value, title="Async mutating route has no recognizable authorization guard",
                                 severity="high", category="async_permission", confidence="medium",
                                 message="An awaited mutation occurs in a POST/PUT/PATCH/DELETE route without a recognized authentication or authorization decorator/guard.",
                                 recommendation="Require authentication and enforce object-level permission checks before awaiting the mutation. Framework middleware may satisfy this rule but must be verified manually.",
                                 cwe="CWE-862"))
                    break

    findings.sort(key=lambda f: (_SEVERITY_ORDER[f.severity], _CATEGORY_ORDER.get(f.category, 9), f.file, f.line, f.id))
    return findings, candidates
