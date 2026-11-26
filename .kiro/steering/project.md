# SpecSentinel Project Steering

## Mission
Build a transparent offline repository change risk and repair copilot. Prefer conservative evidence and explicit uncertainty over speculative findings.

## Non-negotiable security rules
- Never execute, import, evaluate, compile to bytecode, or write submitted source.
- Never treat a diff path as a filesystem path.
- Never accept arbitrary shell commands, test paths, package installs, or test source from clients.
- Keep runtime standard-library-only and network-free.
- Keep the server loopback-only and single-user; do not add public deployment shortcuts.
- Render all analyzer-controlled strings as text in the browser.
- Patches are suggestions only and must remain syntax-checked and review-required.

## Analysis conventions
- Python findings must come from AST inspection, not regex pretending to be AST.
- JavaScript/TypeScript must always be labeled lexical heuristic.
- Confidence describes pattern certainty, not exploitability.
- Expose exact source evidence and line numbers.
- Missing context should produce an analysis gap, not a guessed vulnerability.
- Keep outputs deterministic and IDs stable for identical input.

## Code conventions
- Python 3.10+, standard library, type hints, small modules, dataclasses, and unittest.
- Vanilla HTML/CSS/JS; no frontend dependencies or external assets.
- Separate parsing, analysis, patch creation, orchestration, tests, and transport.
- Add fixtures for both true positives and false positives before changing a rule.
- Update benchmark reports after intentional fixture/rule changes.

## Verification
Run `python -m unittest discover -s tests -v`, `python benchmark.py --check`, and a localhost server smoke test. Any change that weakens a security boundary requires explicit human review.

## Competition workflow boundaries
This project does not register, log in, accept rules, publish, push, or claim Kiro usage. The `.kiro/hooks` file is an illustrative integration example only; verify its schema with the installed CLI before use.
