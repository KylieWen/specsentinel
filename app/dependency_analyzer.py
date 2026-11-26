"""Small offline dependency signature set, not a vulnerability database."""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from .models import Finding, VirtualFile

# name -> (fixed baseline, severity, short offline rationale)
_PY_SIGNATURES = {
    "pyyaml": ("5.4", "high", "PyYAML versions before 5.4 have known unsafe-loader issues (including CVE-2020-14343)."),
    "urllib3": ("1.26.5", "high", "Older urllib3 releases have known request-smuggling/proxy parsing advisories; 1.26.5 is the curated baseline."),
    "setuptools": ("65.5.1", "medium", "Older setuptools releases include known package-index parsing vulnerabilities; 65.5.1 is the curated baseline."),
}
_JS_SIGNATURES = {
    "lodash": ("4.17.21", "high", "Versions before 4.17.21 include known prototype-pollution paths."),
    "axios": ("1.6.0", "medium", "Versions before 1.6.0 include known SSRF/data-exposure advisories; 1.6.0 is the curated baseline."),
    "minimist": ("1.2.6", "high", "Versions before 1.2.6 include known prototype-pollution paths."),
    "jsonwebtoken": ("9.0.0", "high", "Versions before 9.0.0 have known verification bypass patterns depending on configuration."),
}
_REQ_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)\s*(===|==|~=|<=|<)\s*([0-9][A-Za-z0-9.*+-]*)")


def _version(value: str) -> tuple[int, ...] | None:
    match = re.match(r"^(\d+(?:\.\d+)*)", value)
    if not match:
        return None
    return tuple(int(part) for part in match.group(1).split("."))


def _below(value: str, baseline: str) -> bool:
    left, right = _version(value), _version(baseline)
    if left is None or right is None:
        return False
    length = max(len(left), len(right))
    left += (0,) * (length - len(left))
    right += (0,) * (length - len(right))
    return left < right


def _finding(vf: VirtualFile, line: int, name: str, spec: str, severity: str, rationale: str) -> Finding:
    title = f"Dependency pin matches an offline risk signature: {name}"
    digest = hashlib.sha256(f"{vf.path}|{line}|{name}|{spec}".encode()).hexdigest()[:10]
    return Finding(
        id=f"dep-{digest}", title=title, severity=severity, category="dependency", confidence="medium",
        analyzer="dependency_signatures", file=vf.path, line=vf.actual_line(line), column=1,
        evidence=spec, message=f"{rationale} This result uses a fixed local signature set, not live advisory data or a lockfile resolver.",
        recommendation=f"Review release notes and upgrade {name} to a supported patched release; regenerate and audit the lockfile. Verify compatibility with curated tests.",
        cwe="CWE-1104",
    )


def analyze_dependencies(vf: VirtualFile) -> list[Finding]:
    path = vf.path.lower().split("#hunk-")[0]
    text = vf.text
    findings: list[Finding] = []
    if path.endswith((".txt", ".toml")) and ("requirements" in path or path.endswith("pyproject.toml")):
        for index, line in enumerate(text.splitlines(), 1):
            match = _REQ_RE.match(line)
            if not match:
                continue
            name, operator, version = match.groups()
            baseline_data = _PY_SIGNATURES.get(name.lower())
            if baseline_data and _below(version, baseline_data[0]):
                findings.append(_finding(vf, index, name, line.strip(), baseline_data[1], baseline_data[2]))
    elif re.search(r"package(?:-[^/]+)?\.json$", path):
        try:
            document = json.loads(text)
        except (json.JSONDecodeError, RecursionError):
            # Diff hunks may not be complete JSON. Match only explicit dependency
            # lines and do not infer the resolved dependency graph.
            document = None
        if isinstance(document, dict):
            entries = []
            for section in ("dependencies", "devDependencies"):
                values = document.get(section, {})
                if isinstance(values, dict):
                    entries.extend((name, str(spec)) for name, spec in values.items())
            for name, spec in entries:
                key = name.lower()
                baseline_data = _JS_SIGNATURES.get(key)
                if baseline_data and _below(spec, baseline_data[0]):
                    line = next((i for i, value in enumerate(text.splitlines(), 1) if f'"{name}"' in value), 1)
                    findings.append(_finding(vf, line, name, f"{name}: {spec}", baseline_data[1], baseline_data[2]))
                elif spec in {"*", "latest"}:
                    line = next((i for i, value in enumerate(text.splitlines(), 1) if f'"{name}"' in value), 1)
                    findings.append(_finding(vf, line, name, f"{name}: {spec}", "low", "An unbounded version specifier makes future dependency resolution non-reproducible."))
                elif spec.startswith(("git+", "git:", "http:", "https:", "github:")):
                    line = next((i for i, value in enumerate(text.splitlines(), 1) if f'"{name}"' in value), 1)
                    findings.append(_finding(vf, line, name, f"{name}: {spec}", "medium", "A URL/VCS dependency is mutable and may bypass registry integrity review."))
        else:
            for index, line in enumerate(text.splitlines(), 1):
                match = re.match(r"\s*\"([^\"]+)\"\s*:\s*\"([^\"]+)\"", line)
                if not match:
                    continue
                name, spec = match.groups()
                baseline_data = _JS_SIGNATURES.get(name.lower())
                if baseline_data and _below(spec, baseline_data[0]):
                    findings.append(_finding(vf, index, name, f"{name}: {spec}", baseline_data[1], baseline_data[2]))
    return findings
