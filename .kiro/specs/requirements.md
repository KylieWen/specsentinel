# SpecSentinel MVP Requirements

## Product goal
Provide a polished, offline, localhost web copilot that reviews repository changes for security risk and suggests conservative repairs without executing submitted content.

## User stories
- As a developer, I can paste a unified Git diff or source snippet and select/auto-detect its language.
- As a reviewer, I can see deterministic findings with severity, confidence, exact evidence, location, CWE when applicable, and repair guidance.
- As a Python maintainer, I can inspect a narrow review-only before/after patch for supported safe cases.
- As a security-conscious user, I can verify that analysis and tests never execute submitted code.
- As a maintainer, I can run deterministic tests and reproduce an aggregate fixed-fixture benchmark.

## Functional requirements
- FR-1: Accept source snippets and unified Git diffs with bounded input.
- FR-2: Parse Python with the standard-library AST and identify dangerous APIs, simple route input-validation gaps, and async permission-pattern gaps.
- FR-3: Scan JavaScript/TypeScript with an explicitly labeled lexical heuristic for dangerous APIs, request-to-sink concatenation, and route-local async permission gaps.
- FR-4: Check selected dependency pins against a fixed offline signature set.
- FR-5: Offer patches only for literal `eval`, argument-list `shell=True`, unsafe YAML loading, and disabled TLS verification; syntax-check Python output and never apply automatically.
- FR-6: Present summary risk score, severity counts, findings, confidence, evidence, before/after diffs, test status, and analyzer limitations in a responsive UI.
- FR-7: Run only constant curated regression fixtures selected by allowlisted suite IDs.
- FR-8: Export a local JSON report.
- FR-9: Include safe/vulnerable samples, deterministic true-positive/false-positive tests, and reproducible benchmark reports.

## Non-functional requirements
- NFR-1: Python standard library only at runtime; no paid service, secret, package install, external API, or runtime network call.
- NFR-2: Never execute, import, compile to bytecode, or write submitted code; never use diff paths as filesystem paths.
- NFR-3: Bind to loopback by default, bound request size, reject unexpected fields, and apply Host/Origin/CSP protections.
- NFR-4: Deterministic output for identical input, excluding HTTP duration.
- NFR-5: Clear confidence semantics and visible heuristic limitations.
- NFR-6: MIT license and complete run/test/methodology documentation.

## Acceptance criteria
- Full unittest suite passes and server smoke test succeeds.
- Every expected category in the fixed benchmark is detected; safe fixtures have no security-category false positives.
- Every proposed Python patch parses and includes review-required guidance.
- Submitted side-effect code cannot create a file through either engine or HTTP API.
- UI works at desktop/mobile widths and renders analyzer content as text.

## Out of scope
Registration, login, rule acceptance, publishing, pushing, Kiro usage claims, live vulnerability APIs, Git repository access, auto-fixing, arbitrary test execution, multi-user deployment, and production authentication.
