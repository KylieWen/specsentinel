# SpecSentinel

**SpecSentinel is a local repository change risk and repair copilot for the Kiroween 2026 project scope.** Paste a unified Git diff or source snippet to get deterministic findings with severity, confidence, exact evidence, analyzer labels, minimal review-only Python patches, and curated regression-test status.

It is an MVP static-analysis aid, **not a proof that code is safe** and not a replacement for human security review.

## Demo video

A 61-second silent-captioned H.264 demo is included at [`media/specsentinel-demo.mp4`](media/specsentinel-demo.mp4). It shows the interface, findings, review-only patch, trust boundary, Kiro review, and fixed-corpus benchmark.

## Run locally

On Windows, double-click `run-windows.bat` to start the server and open the browser. Requirements: Python 3.10+ and a modern browser. No packages, accounts, API keys, paid services, or network access are required.

```bash
cd specsentinel
python run.py
```

Open <http://127.0.0.1:8765>. The server binds only to loopback. To choose another local port or open the browser automatically:

```bash
python run.py --port 9000 --open
```

Stop it with `Ctrl+C`.

## Static demo for GitHub Pages

The `web/` directory can be hosted as a static site. Open `?demo=1` to use four precomputed bundled samples without a backend:

```bash
python -m http.server 8766 --directory web
```

Open <http://127.0.0.1:8766/?demo=1>. The static mode never accepts arbitrary source for analysis; use the local app for custom input. Set the GitHub Pages source to the `web/` folder.

## Test and benchmark

From the project root:

```bash
python -m unittest discover -s tests -v
python benchmark.py
python benchmark.py --check
python build_demo_data.py --check
```

The benchmark reads only the fixed manifest at `benchmarks/manifest.json` and bundled files in `fixtures/`. It writes deterministic `benchmarks/report.json` and `benchmarks/report.md`. `--check` fails when the committed reports are stale. The current v2 corpus has 34 fixtures (17 vulnerable, 17 safe), 19 category true positives, 0 false positives, 0 false negatives, and 0 analysis gaps.

The in-product **Run curated regression tests** option analyzes a fixed set of bundled constant snippets. It does not run submitted code and does not accept arbitrary commands, test paths, or package installation. The full unittest suite tests analyzer behavior, patch validity, API boundaries, and the fixed corpus.

## What it checks

| Area | Python AST | JS/TS lexical heuristic |
|---|---|---|
| Dangerous APIs | `eval`/`exec`, shell commands, `shell=True`, unsafe pickle/marshal, unsafe YAML loaders, disabled TLS verification | `eval`, `Function`, child-process shell calls, DOM HTML sinks, React `dangerouslySetInnerHTML` |
| Input validation | Route parameter/request-derived names reaching command, SQL, file, or deserialization sinks without a local validator | Same-line request data concatenated into SQL, process, or file operations |
| Async permissions | Mutating async routes with awaited persistence operations but no recognizable auth decorator/guard | Route-local awaited mutation without visible auth middleware |
| Dependencies | Selected requirements/PyPI pins | Selected `package.json` pins, unbounded specs, URL/VCS specs |

Additional checks cover known-bad direct pins for PyYAML, urllib3, setuptools, lodash, axios, minimist, and jsonwebtoken. This is a deliberately small offline signature set, **not** a CVE database, advisory feed, lockfile resolver, or transitive dependency graph.

### Methodology

1. **Parse the input as text only.** Python uses `ast.parse`; no `eval`, `exec`, compilation to bytecode, imports of submitted modules, or subprocess execution occurs.
2. **Preserve diff semantics.** Removed lines and deleted-only files are excluded. Hunk additions/context are dedented into virtual documents with a map back to new-file line numbers. Paths are display labels and are never opened.
3. **Apply conservative local rules.** AST checks inspect calls, route parameter names, simple name-based data flow, decorators, and awaited mutations. They do not resolve aliases, interprocedural flows, framework middleware, or object capabilities.
4. **Label uncertainty.** Confidence measures confidence in the source pattern, not likelihood of exploitation. JavaScript/TypeScript has no parser, type model, or control-flow graph; its results are always labeled `js_ts_lexical`.
5. **Suggest narrow repairs.** Patch candidates are limited to literal-only `eval` → `ast.literal_eval`, argument-list `shell=True` removal, `yaml.load` → `yaml.safe_load`, and `verify=False` removal. Python output is syntax-checked. Patches are never auto-applied and often intentionally narrow behavior.
6. **Run only trusted tests.** The API accepts curated suite IDs from a constant registry. The registry analyzes bundled snippets; untrusted input never selects or becomes a test.

Risk score is a deterministic triage aid: critical 35, high 20, medium 8, low 3, capped at 100. It is not a calibrated probability.

## Security boundaries

- Runtime uses the Python standard library only. The frontend has no third-party assets, analytics, fonts, or external requests.
- The server accepts JSON only at `POST /api/analyze`, bounds body/input size, rejects unexpected fields and chunked bodies, and never reads diff paths.
- Host and Origin checks mitigate DNS rebinding/cross-origin access. The default bind is `127.0.0.1`; other loopback addresses are allowed explicitly.
- Responses include CSP, `nosniff`, frame denial, and same-origin policies. The UI renders all analyzer data with `textContent`, not HTML injection.
- Input is held in memory for the request. SpecSentinel writes no analysis history, telemetry, source copies, or patches to disk.
- Do not expose the server through a reverse proxy or public tunnel. It is designed for single-user localhost use.

API shape:

```json
{
  "mode": "snippet",
  "content": "value = eval(user_input)\n",
  "filename": "example.py",
  "language": "auto",
  "run_tests": false,
  "test_suites": ["regression"]
}
```

Supported modes: `snippet`, `diff`. Supported language overrides: `auto`, `python`, `javascript`, `typescript`. Maximum content: 512,000 characters. Response sections: `summary`, `findings`, `patches`, `files`, `notes`, `security`, `tests`, `duration_ms`.

## Project layout

```text
app/                 parser, analyzers, patch builder, engine, curated tests, server
web/                 responsive localhost UI and static Pages demo
fixtures/            safe/vulnerable samples and fixed benchmark corpus
tests/               deterministic unittest suite
benchmarks/          fixed manifest and generated aggregate reports
build_demo_data.py   deterministic static-demo payload generator
.kiro/specs/         requirements, design, implementation tasks
.kiro/steering/      project boundaries and conventions
.kiro/hooks/         current Kiro IDE 1.x Stop hook that runs the deterministic test suite
KIRO_REVIEW.md       real Kiro session, findings, and post-review fixes
run.py               localhost entry point
benchmark.py         deterministic benchmark generator
LICENSE              MIT license
```

## Known gaps

- JavaScript/TypeScript is lexical only; no syntax/type/framework awareness.
- Python data flow is function-local and name-based; aliases, global middleware, custom validators, and interprocedural authorization can be missed.
- Dependency checks are offline and incomplete; no live advisories, semver resolver, SBOM, or transitive graph.
- Diff hunks may be incomplete syntactic units. SpecSentinel reports an analysis gap instead of guessing.
- No Git integration, automatic patch application, history, multi-user support, or production authentication.
- The hook uses the current Kiro IDE 1.x standalone JSON schema and runs the unittest suite on the `Stop` trigger.

## Kiro usage

SpecSentinel was reviewed in **Kiro IDE 1.4.236** using a Google-authenticated session. Kiro read `app/server.py`, `app/python_analyzer.py`, and `app/js_analyzer.py`, ran the 42-test suite, and returned twelve concrete findings. The reviewed issues were fixed and regression tests were added; the current suite has 54 tests, including static-demo payload, subpath-safe Pages assets, and Windows rejected-request handling checks. See [KIRO_REVIEW.md](KIRO_REVIEW.md) for the session ID, prompt, findings, and verification evidence.

## License

MIT. See [LICENSE](LICENSE).
