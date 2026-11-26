"""Fixed, curated regression checks. Never receives or executes submitted code."""
from __future__ import annotations

from typing import Any

from .engine import analyze
from .models import VirtualFile

# These snippets are constants shipped with SpecSentinel, not request content.
_CURATED_SNIPPETS = {
    "python-dangerous-api": ("sample.py", "result = eval('1 + 1')\n", "dangerous_api"),
    "python-safe-literal": ("sample.py", "import ast\nresult = ast.literal_eval('1 + 1')\n", None),
    "python-async-permission": ("routes.py", "@app.delete('/users/{user_id}')\nasync def delete_user(user_id):\n    await db.users.delete(user_id)\n", "async_permission"),
    "javascript-dangerous-api": ("sample.js", "const result = eval(userInput);\n", "dangerous_api"),
    "javascript-safe-text": ("sample.js", "element.textContent = userInput;\n", None),
}

SUITES: dict[str, list[str]] = {
    "python-core": ["python-dangerous-api", "python-safe-literal", "python-async-permission"],
    "lexical-core": ["javascript-dangerous-api", "javascript-safe-text"],
    "regression": ["python-dangerous-api", "python-safe-literal", "javascript-dangerous-api", "javascript-safe-text"],
}


def run_curated_tests(suite_ids: list[str] | None = None) -> dict[str, Any]:
    """Run only IDs in the immutable registry above; unknown IDs are rejected."""
    requested = suite_ids or ["regression"]
    if not isinstance(requested, list) or len(requested) > len(SUITES):
        raise ValueError("Invalid curated suite selection.")
    cases: list[str] = []
    for suite_id in requested:
        if suite_id not in SUITES:
            raise ValueError(f"Unknown curated suite: {suite_id}")
        for case_id in SUITES[suite_id]:
            if case_id not in cases:
                cases.append(case_id)
    results: list[dict[str, Any]] = []
    for case_id in cases:
        filename, source, expected = _CURATED_SNIPPETS[case_id]
        # Fixed trusted analyzer input only. analyze() parses text; it never runs it.
        result = analyze(mode="snippet", content=source, filename=filename, language="auto")
        actual = {finding["category"] for finding in result["findings"]}
        passed = (expected in actual) if expected else not actual
        results.append({
            "id": case_id, "passed": passed, "expected_category": expected,
            "actual_categories": sorted(actual), "trusted_fixture": True,
        })
    passed_count = sum(1 for result in results if result["passed"])
    return {
        "status": "passed" if passed_count == len(results) else "failed",
        "selected_suites": requested,
        "case_count": len(results),
        "passed": passed_count,
        "failed": len(results) - passed_count,
        "cases": results,
        "boundary": "Only bundled constant fixtures were analyzed. Submitted code and requested commands were never executed.",
    }
