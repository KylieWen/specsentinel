#!/usr/bin/env python3
"""Run the fixed SpecSentinel benchmark and write deterministic reports."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from app.engine import analyze

ROOT = Path(__file__).resolve().parent
MANIFEST = ROOT / "benchmarks" / "manifest.json"
FIXTURES = ROOT / "fixtures"
JSON_REPORT = ROOT / "benchmarks" / "report.json"
MD_REPORT = ROOT / "benchmarks" / "report.md"
SECURITY_CATEGORIES = {"dangerous_api", "input_validation", "async_permission", "dependency"}


def percentage(numerator: int, denominator: int) -> float:
    return round(100 * numerator / denominator, 2) if denominator else 100.0


def run_benchmark() -> dict:
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    corpus_hash = hashlib.sha256()
    cases = []
    tp = fp = fn = 0
    fixture_tp = fixture_fp = fixture_fn = 0
    gaps = 0
    for spec in manifest["cases"]:
        path = FIXTURES / spec["path"]
        content = path.read_text(encoding="utf-8")
        corpus_hash.update(spec["path"].encode() + b"\0" + content.encode() + b"\0")
        result = analyze(mode=spec["mode"], content=content, filename=spec["path"], language="auto")
        findings = result["findings"]
        security = [f for f in findings if f["category"] in SECURITY_CATEGORIES]
        actual_categories = {f["category"] for f in security}
        expected_categories = set(spec["expected_categories"])
        case_tp = len(expected_categories & actual_categories)
        case_fn = len(expected_categories - actual_categories)
        case_fp = sum(1 for f in security if f["category"] not in expected_categories)
        tp += case_tp
        fn += case_fn
        fp += case_fp
        case_gap = sum(1 for f in findings if f["category"] == "analysis_gap")
        gaps += case_gap
        detected = bool(actual_categories & expected_categories)
        if spec["expected_vulnerable"] and detected:
            fixture_tp += 1
        elif spec["expected_vulnerable"]:
            fixture_fn += 1
        elif security:
            fixture_fp += 1
        else:
            fixture_tp += 1
        cases.append({
            "path": spec["path"],
            "mode": spec["mode"],
            "expected_vulnerable": spec["expected_vulnerable"],
            "expected_categories": sorted(expected_categories),
            "actual_categories": sorted(actual_categories),
            "detected": detected,
            "true_positives": case_tp,
            "false_positives": case_fp,
            "false_negatives": case_fn,
            "analysis_gaps": case_gap,
            "finding_ids": [f["id"] for f in findings],
        })
    precision = percentage(tp, tp + fp)
    recall = percentage(tp, tp + fn)
    f1 = round(2 * precision * recall / (precision + recall), 2) if precision + recall else 0.0
    fixture_precision = percentage(fixture_tp, fixture_tp + fixture_fp)
    fixture_recall = percentage(fixture_tp, fixture_tp + fixture_fn)
    fixture_f1 = round(2 * fixture_precision * fixture_recall / (fixture_precision + fixture_recall), 2) if fixture_precision + fixture_recall else 0.0
    return {
        "fixture_set": manifest["fixture_set"],
        "corpus_sha256": corpus_hash.hexdigest(),
        "method": "Category-level micro scoring on a fixed hand-labeled corpus. analysis_gap is reported separately and excluded from security precision/recall.",
        "totals": {
            "fixtures": len(cases),
            "vulnerable_fixtures": sum(1 for c in manifest["cases"] if c["expected_vulnerable"]),
            "safe_fixtures": sum(1 for c in manifest["cases"] if not c["expected_vulnerable"]),
            "category_true_positives": tp,
            "category_false_positives": fp,
            "category_false_negatives": fn,
            "analysis_gaps": gaps,
        },
        "category_metrics": {"precision_percent": precision, "recall_percent": recall, "f1_percent": f1},
        "fixture_metrics": {"precision_percent": fixture_precision, "recall_percent": fixture_recall, "f1_percent": fixture_f1},
        "limitations": [
            "Small illustrative corpus, not an independent security evaluation or generalization claim.",
            "JavaScript/TypeScript labels measure lexical pattern recall only.",
            "Dependency labels cover only the bundled offline signatures.",
        ],
        "cases": cases,
    }


def render_markdown(report: dict) -> str:
    totals = report["totals"]
    category = report["category_metrics"]
    fixture = report["fixture_metrics"]
    lines = [
        "# SpecSentinel Fixed-Fixture Benchmark", "",
        f"Fixture set: `{report['fixture_set']}` · {totals['fixtures']} cases ({totals['vulnerable_fixtures']} vulnerable, {totals['safe_fixtures']} safe).", "",
        "## Aggregate metrics", "",
        "| Measurement | Result |", "|---|---:|",
        f"| Category precision | {category['precision_percent']:.2f}% |",
        f"| Category recall | {category['recall_percent']:.2f}% |",
        f"| Category F1 | {category['f1_percent']:.2f}% |",
        f"| Fixture precision | {fixture['precision_percent']:.2f}% |",
        f"| Fixture recall | {fixture['recall_percent']:.2f}% |",
        f"| Fixture F1 | {fixture['f1_percent']:.2f}% |",
        f"| Category TP / FP / FN | {totals['category_true_positives']} / {totals['category_false_positives']} / {totals['category_false_negatives']} |",
        f"| AST analysis gaps | {totals['analysis_gaps']} |", "",
        report["method"], "",
        "## Per-fixture results", "",
        "| Fixture | Expected categories | Actual categories | TP | FP | FN | Gaps |", "|---|---|---|---:|---:|---:|---:|",
    ]
    for case in report["cases"]:
        lines.append(f"| `{case['path']}` | {', '.join(case['expected_categories']) or 'safe'} | {', '.join(case['actual_categories']) or 'none'} | {case['true_positives']} | {case['false_positives']} | {case['false_negatives']} | {case['analysis_gaps']} |")
    lines.extend(["", "## Limitations", ""] + [f"- {item}" for item in report["limitations"]])
    lines.extend(["", f"Corpus SHA-256: `{report['corpus_sha256']}`", ""])
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true", help="Fail if committed reports differ from a fresh deterministic run")
    args = parser.parse_args()
    report = run_benchmark()
    json_text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    md_text = render_markdown(report)
    if args.check:
        if not JSON_REPORT.exists() or not MD_REPORT.exists() or JSON_REPORT.read_text(encoding="utf-8") != json_text or MD_REPORT.read_text(encoding="utf-8") != md_text:
            raise SystemExit("Benchmark reports are stale. Run: python benchmark.py")
        print("Benchmark reports are current.")
        return
    JSON_REPORT.write_text(json_text, encoding="utf-8")
    MD_REPORT.write_text(md_text, encoding="utf-8")
    metrics = report["category_metrics"]
    print(f"Benchmarked {report['totals']['fixtures']} fixtures: precision {metrics['precision_percent']:.2f}%, recall {metrics['recall_percent']:.2f}%, F1 {metrics['f1_percent']:.2f}%")
    print(f"Reports: {JSON_REPORT} and {MD_REPORT}")


if __name__ == "__main__":
    main()
