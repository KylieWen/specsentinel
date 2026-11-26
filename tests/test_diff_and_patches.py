from __future__ import annotations

import ast
import textwrap
import unittest
from pathlib import Path

from app.diff import parse_unified_diff
from app.engine import analyze
from app.patches import build_patches
from app.python_analyzer import analyze_python
from app.models import VirtualFile

ROOT = Path(__file__).resolve().parent.parent


def analyze_diff(content: str):
    return analyze(mode="diff", content=content)


class DiffTests(unittest.TestCase):
    def test_added_vulnerability_is_found_at_new_line(self):
        content = '''diff --git a/a.py b/a.py
--- a/a.py
+++ b/a.py
@@ -1,3 +1,4 @@
 import os
 
 def run(command):
+    os.system(command)
+    return True
'''
        result = analyze_diff(content)
        dangerous = [f for f in result["findings"] if f["category"] == "dangerous_api"]
        self.assertEqual(1, len(dangerous))
        self.assertEqual("a.py", dangerous[0]["file"])
        self.assertEqual(4, dangerous[0]["line"])

    def test_removed_vulnerability_is_not_reported(self):
        content = '''diff --git a/a.py b/a.py
--- a/a.py
+++ b/a.py
@@ -1,3 +1,2 @@
 import ast
 def parse(text):
-    return eval(text)
+    return ast.literal_eval(text)
'''
        result = analyze_diff(content)
        self.assertEqual([], [f for f in result["findings"] if f["category"] != "analysis_gap"])

    def test_deleted_only_file_has_no_security_findings(self):
        content = '''diff --git a/old.py b/old.py
deleted file mode 100644
--- a/old.py
+++ /dev/null
@@ -1,2 +0,0 @@
-import os
-os.system(command)
'''
        result = analyze_diff(content)
        self.assertFalse(any(f["category"] != "analysis_gap" for f in result["findings"]))

    def test_diff_paths_are_labels_not_filesystem_reads(self):
        content = '''--- a/../../secret.py
+++ b/../../secret.py
@@ -1 +1 @@
-pass
+eval(user_input)
'''
        files, _, _ = parse_unified_diff(content)
        self.assertEqual("../../secret.py", files[0].path)
        result = analyze_diff(content)
        self.assertTrue(any(f["category"] == "dangerous_api" for f in result["findings"]))

    def test_rejects_non_diff_in_diff_mode(self):
        with self.assertRaises(ValueError):
            analyze_diff("print('hello')")


class PatchTests(unittest.TestCase):
    def test_literal_eval_patch_has_import_and_valid_diff(self):
        result = analyze(mode="snippet", content="def parse(text):\n    return eval('[1, 2]')\n", filename="safe_patch.py")
        self.assertEqual(1, len(result["patches"]))
        patch = result["patches"][0]
        self.assertIn("import ast", patch["after"])
        self.assertIn("ast.literal_eval", patch["after"])
        self.assertIn("-    return eval", patch["diff"])
        self.assertIn("+    return ast.literal_eval", patch["diff"])
        self.assertIn("Review required", patch["notes"])

    def test_non_literal_eval_has_no_unsafe_patch(self):
        result = analyze(mode="snippet", content="value = eval(user_input)\n", filename="risky.py")
        self.assertEqual([], result["patches"])

    def test_shell_list_patch_is_minimal_and_parses(self):
        source = 'import subprocess\nsubprocess.run(["git", "status"], shell=True)\n'
        result = analyze(mode="snippet", content=source, filename="command.py")
        self.assertEqual(1, len(result["patches"]))
        patch = result["patches"][0]
        self.assertNotIn("shell=True", patch["after"])
        ast.parse(patch["after"])

    def test_yaml_and_tls_patch_safety(self):
        cases = [
            ("import yaml\nvalue = yaml.load(text)\n", "yaml.safe_load"),
            ("import requests\nrequests.get(url, verify=False)\n", "verify=False"),
        ]
        for source, removed in cases:
            with self.subTest(source=source):
                result = analyze(mode="snippet", content=source)
                self.assertEqual(1, len(result["patches"]))
                self.assertNotIn("yaml.load(" if "yaml" in source else "verify=False", result["patches"][0]["after"])
                if "yaml" in source:
                    self.assertIn("yaml.safe_load", result["patches"][0]["after"])
                ast.parse(result["patches"][0]["after"])

    def test_patch_builder_rejects_out_of_range_candidate(self):
        vf = VirtualFile("x.py", "pass\n")
        bad = [{"start_line": 3, "end_line": 3, "before": "x", "after": "y", "patch_key": "none", "title": "bad", "notes": "bad", "finding_id": "x"}]
        self.assertEqual([], build_patches(vf, bad))

    def test_every_committed_python_patch_syntax_checks(self):
        for name in ("safe.py", "vulnerable.py"):
            source = (ROOT / "fixtures" / name).read_text(encoding="utf-8")
            findings, candidates = analyze_python(VirtualFile(name, source))
            for patch in build_patches(VirtualFile(name, source), candidates):
                snippet = patch.after.removeprefix("import ast\n\n")
                ast.parse(textwrap.dedent(snippet))


if __name__ == "__main__":
    unittest.main()
