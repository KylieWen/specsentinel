# SpecSentinel MVP Design

## Architecture
A dependency-free Python package exposes a pure `analyze()` orchestrator. `run.py` starts a loopback `ThreadingHTTPServer`; the browser UI calls only same-origin `/api/analyze` and static assets.

```text
Browser textarea -> JSON API -> input validation -> unified diff parser (optional)
                                              -> Python AST / JS-TS lexical / dependency signatures
                                              -> review-only patch builder
                                              -> fixed curated test registry (optional)
                                              -> JSON report -> text-safe DOM rendering
```

## Trust boundaries
- Submitted source is untrusted text. It is never imported, executed, evaluated, compiled to bytecode, passed to a shell, or written to disk.
- Diff filenames are display labels. No repository files are read.
- The test registry is code-owned. Client-provided suite IDs are checked against a constant allowlist; client content cannot become a test or command.
- The HTTP process is loopback-only and single-user. Host/Origin checks, body limits, field allowlists, CSP, and same-origin policies reduce browser exposure.

## Analysis design
- `app/diff.py`: parses file/hunk headers; excludes removed lines and deleted-only files; builds virtual post-change hunk documents and new-line maps.
- `app/python_analyzer.py`: AST call-name checks, literal-only patch candidacy, route parameter/request-name to sink checks, and async mutating-route auth-pattern checks.
- `app/js_analyzer.py`: masks comments/string bodies while preserving coordinates, then applies explicitly heuristic regex rules and a bounded route-local window.
- `app/dependency_analyzer.py`: compares selected direct pins to fixed baselines. It does not resolve versions or access advisories.
- `app/patches.py`: applies candidate edits in memory, adds `import ast` where needed, parses the result, and emits unified diffs.
- `app/engine.py`: language routing, notes, deduplication, stable severity ordering, score, security statement, and optional curated tests.
- `app/server.py`: strict JSON API and static file allowlist. Errors never return stack traces or source content.

## Data and scoring
Findings have a stable ID, title, severity, category, confidence, analyzer, file/line/column, evidence, message, recommendation, CWE, and optional patch key. Risk score weights critical/high/medium/low as 35/20/8/3 and caps at 100. This is triage, not calibrated probability.

## UI design
Dark, responsive two-panel workspace: sample/input controls on the left, summary/findings/patches/tests on the right. Severity colors are paired with text labels. All remote data is rendered with `textContent`. No external fonts, images, scripts, analytics, or network calls.

## Patch policy
Only these cases generate candidates:
1. `eval` whose sole argument is accepted by `ast.literal_eval`.
2. `shell=True` with an AST list/tuple command.
3. Unsafe YAML load calls with no positional custom loader.
4. `verify=False` HTTP calls.

All candidates are in-memory, syntax-checked, review-only, and never applied. Semantic compatibility remains a human responsibility.

## Curated tests
`_CURATED_SNIPPETS` contains fixed trusted text. `SUITES` maps allowlisted IDs to those cases. The cases are analyzed by the engine, not executed. Unknown IDs fail closed.

## Benchmark
A fixed 24-case manifest labels expected security categories. Category-level micro precision/recall/F1 and fixture-level metrics are reported. `analysis_gap` is counted separately. A corpus hash makes fixture drift visible.

## Failure behavior
Invalid JSON, unsupported fields/modes/languages, oversized bodies, malformed diffs, unknown suites, and parse gaps produce bounded errors or explicit low-severity gaps. Internal exceptions return a generic 500 and never expose input or stack traces.
