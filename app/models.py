"""Shared data models. No model method performs I/O or executes input."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class Finding:
    id: str
    title: str
    severity: str
    category: str
    confidence: str
    analyzer: str
    file: str
    line: int
    column: int
    evidence: str
    message: str
    recommendation: str
    cwe: str = ""
    patch_key: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Patch:
    id: str
    finding_id: str
    title: str
    language: str
    file: str
    before: str
    after: str
    diff: str
    notes: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class VirtualFile:
    path: str
    text: str
    line_map: list[int | None] = field(default_factory=list)
    new_file: bool = False
    deleted: bool = False

    def actual_line(self, local_line: int) -> int:
        if self.line_map and 1 <= local_line <= len(self.line_map):
            mapped = self.line_map[local_line - 1]
            if mapped is not None:
                return mapped
        return local_line


@dataclass
class AnalysisResult:
    findings: list[Finding]
    patches: list[Patch]
    files: list[dict[str, Any]]
    notes: list[str]

    @property
    def risk_score(self) -> int:
        weights = {"critical": 35, "high": 20, "medium": 8, "low": 3}
        return min(100, sum(weights.get(f.severity, 0) for f in self.findings))

    @property
    def risk_label(self) -> str:
        severities = {finding.severity for finding in self.findings}
        if "critical" in severities:
            return "critical"
        if "high" in severities or self.risk_score >= 40:
            return "high"
        if "medium" in severities or self.risk_score >= 15:
            return "medium"
        if severities:
            return "low"
        return "clear"

    def to_dict(self) -> dict[str, Any]:
        counts = {key: 0 for key in ("critical", "high", "medium", "low")}
        for finding in self.findings:
            counts[finding.severity] += 1
        return {
            "summary": {
                "risk_score": self.risk_score,
                "risk_label": self.risk_label,
                "counts": counts,
                "finding_count": len(self.findings),
                "file_count": len(self.files),
                "analyzers": sorted({f.analyzer for f in self.findings}) or ["none"],
            },
            "findings": [f.to_dict() for f in self.findings],
            "patches": [p.to_dict() for p in self.patches],
            "files": self.files,
            "notes": self.notes,
        }
