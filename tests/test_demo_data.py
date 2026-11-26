from __future__ import annotations

import json
import unittest
from pathlib import Path

from build_demo_data import build_demo_data

ROOT = Path(__file__).resolve().parent.parent


class StaticDemoTests(unittest.TestCase):
    def test_demo_payload_is_current(self):
        payload = json.loads((ROOT / "web" / "demo-data.json").read_text(encoding="utf-8"))
        self.assertEqual(payload, build_demo_data())

    def test_every_sample_has_plain_and_tested_results(self):
        payload = json.loads((ROOT / "web" / "demo-data.json").read_text(encoding="utf-8"))
        self.assertEqual({"vulnerable", "safe", "javascript", "diff"}, set(payload))
        for sample in payload.values():
            self.assertEqual({"plain", "tested"}, set(sample))
            self.assertEqual("not_run", sample["plain"]["tests"]["status"])
            self.assertEqual("passed", sample["tested"]["tests"]["status"])


if __name__ == "__main__":
    unittest.main()
