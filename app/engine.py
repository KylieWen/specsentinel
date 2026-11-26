"""Deterministic analysis orchestrator with explicit security boundaries."""
from __future__ import annotations

import re
from typing import Any

from .dependency_analyzer import analyze_dependencies
from .diff import parse_unified_diff
from .js_analyzer import analyze_javascript
from .models import AnalysisResult, Finding, Patch, VirtualFile
from .patches import build_patches
from .python_analyzer import analyze_python

MAX_INPUT_CHARS = 512_000
_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def infer_language(path: str) -> str:
    lower = path.lower()
    if lower.endswith((".py", ".pyi")):
        return "python"
    if lower.endswith((".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")):
        return "javascript"
    if re.search(r"(requirements[^/]*\.txt|pyproject\.toml|package(?:-[^/]+)?\.json)$", lower):
        return "manifest"
    return "unknown"


def analyze(*, mode: str, content: str, filename: str = "snippet.py",
            language: str = "auto", run_tests: bool = False,
            test_suites: list[str] | None = None) -> dict[str, Any]:
    if mode not in {"snippet", "diff"}:
        raise ValueError("mode must be 'snippet' or 'diff'.")
    if not isinstance(content, str) or not content.strip():
        raise ValueError("Provide a non-empty diff or source snippet.")
    if len(content) > MAX_INPUT_CHARS:
        raise ValueError(f"Input exceeds the {MAX_INPUT_CHARS:,} character limit.")
    if not isinstance(filename, str) or len(filename) > 240 or "\x00" in filename:
        raise ValueError("Invalid display filename.")
    if language not in {"auto", "python", "javascript", "typescript"}:
        raise ValueError("Unsupported language selection.")

    notes = [
        "Offline deterministic analysis; no submitted code was executed, imported, or written to disk.",
        "Findings are source-pattern evidence, not proof of exploitability. Confidence reflects analyzer certainty, not risk severity.",
        "Dependency checks use a small fixed offline signature set, not live advisories or transitive resolution.",
    ]
    if mode == "diff":
        virtual_files, _, diff_notes = parse_unified_diff(content)
        notes.extend(diff_notes)
        notes.append("Diff analysis examines post-change additions/context hunk by hunk; incomplete syntactic units may produce an AST analysis gap.")
    else:
        virtual_files = [VirtualFile(filename, content)]

    all_findings: list[Finding] = []
    all_patches: list[Patch] = []
    file_records: list[dict[str, Any]] = []
    lexical_seen = False
    for vf in virtual_files:
        selected = infer_language(vf.path) if language == "auto" else ("javascript" if language in {"javascript", "typescript"} else language)
        file_findings: list[Finding] = []
        candidates: list[dict[str, Any]] = []
        if selected == "python":
            file_findings, candidates = analyze_python(vf)
            file_patches = build_patches(vf, candidates)
        elif selected in {"javascript", "typescript"}:
            file_findings, _ = analyze_javascript(vf)
            file_patches = []
            lexical_seen = True
        elif selected == "manifest":
            file_findings = analyze_dependencies(vf)
            file_patches = []
        else:
            file_findings = []
            file_patches = []
            notes.append(f"No analyzer is available for '{vf.path}'. Supported source: Python, JavaScript/TypeScript, and selected manifests.")
        all_findings.extend(file_findings)
        all_patches.extend(file_patches)
        file_records.append({
            "path": vf.path,
            "language": selected,
            "analyzer": "python_ast" if selected == "python" else "js_ts_lexical" if selected in {"javascript", "typescript"} else "dependency_signatures" if selected == "manifest" else "none",
            "line_count": len(vf.text.splitlines()),
            "new_file": vf.new_file,
        })

    if lexical_seen:
        notes.append("JavaScript/TypeScript results come only from a lexical heuristic scan; there is no type-aware parser, framework model, or data-flow proof.")

    # Multiple diff hunks can overlap. Keep the highest-severity representative.
    unique: dict[tuple[str, int, str, str], Finding] = {}
    for finding in all_findings:
        normalized_file = re.sub(r"#hunk-\d+$", "", finding.file)
        finding.file = normalized_file
        key = (normalized_file, finding.line, finding.category, finding.title)
        previous = unique.get(key)
        if previous is None or _SEVERITY_ORDER[finding.severity] < _SEVERITY_ORDER[previous.severity]:
            unique[key] = finding
    findings = sorted(unique.values(), key=lambda f: (_SEVERITY_ORDER[f.severity], f.file, f.line, f.category, f.id))

    finding_ids = {f.id for f in findings}
    unique_patches: dict[str, Patch] = {}
    for patch in all_patches:
        if patch.finding_id in finding_ids:
            patch.file = re.sub(r"#hunk-\d+$", "", patch.file)
            unique_patches[patch.id] = patch
    patches = sorted(unique_patches.values(), key=lambda p: (p.file, p.finding_id))

    result = AnalysisResult(findings=findings, patches=patches, files=file_records, notes=list(dict.fromkeys(notes)))
    response = result.to_dict()
    response["security"] = {
        "submitted_code_executed": False,
        "submitted_code_imported": False,
        "submitted_content_written": False,
        "external_network_calls": False,
        "patch_application": "never",
        "test_execution_scope": "bundled curated fixtures only",
    }
    if run_tests:
        from .curated_tests import run_curated_tests
        response["tests"] = run_curated_tests(test_suites)
    else:
        response["tests"] = {"status": "not_run", "case_count": 0, "passed": 0, "failed": 0, "cases": [],
                             "boundary": "Curated tests were not requested. Submitted code is never used as a test."}
    return response
