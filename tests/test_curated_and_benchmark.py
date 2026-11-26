from __future__ import annotations

import json
import unittest
from pathlib import Path

from app.curated_tests import SUITES, run_curated_tests
from app.engine import analyze
from benchmark import run_benchmark

ROOT = Path(__file__).resolve().parent.parent
SECURITY = {"dangerous_api", "input_validation", "async_permission", "dependency"}


class CuratedTestBoundaryTests(unittest.TestCase):
    def test_all_curated_suites_pass(self):
        for suite_id in SUITES:
            with self.subTest(suite=suite_id):
                result = run_curated_tests([suite_id])
                self.assertEqual("passed", result["status"])
                self.assertEqual(result["case_count"], result["passed"])
                self.assertTrue(all(case["trusted_fixture"] for case in result["cases"]))

    def test_unknown_suite_is_rejected(self):
        with self.assertRaises(ValueError):
            run_curated_tests(["submitted-command"])

    def test_duplicate_suites_do_not_duplicate_cases(self):
        result = run_curated_tests(["regression", "python-core"])
        ids = [case["id"] for case in result["cases"]]
        self.assertEqual(len(ids), len(set(ids)))

    def test_request_can_select_only_curated_tests(self):
        result = analyze(mode="snippet", content="eval(user_input)\n", run_tests=True, test_suites=["python-core"])
        self.assertEqual("passed", result["tests"]["status"])
        self.assertIn("never executed", result["tests"]["boundary"])


class FixedBenchmarkTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = json.loads((ROOT / "benchmarks" / "manifest.json").read_text(encoding="utf-8"))
        cls.report = run_benchmark()

    def test_fixed_fixture_count(self):
        self.assertEqual(24, self.report["totals"]["fixtures"])

    def test_every_expected_category_is_detected(self):
        for case in self.report["cases"]:
            with self.subTest(case=case["path"]):
                self.assertEqual(0, case["false_negatives"], case)

    def test_safe_fixtures_have_no_security_findings(self):
        for case in self.report["cases"]:
            if not case["expected_vulnerable"]:
                with self.subTest(case=case["path"]):
                    self.assertEqual([], case["actual_categories"], case)

    def test_benchmark_has_no_analysis_gaps(self):
        self.assertEqual(0, self.report["totals"]["analysis_gaps"])

    def test_corpus_digest_is_stable(self):
        self.assertEqual(self.report["corpus_sha256"], run_benchmark()["corpus_sha256"])


if __name__ == "__main__":
    unittest.main()
