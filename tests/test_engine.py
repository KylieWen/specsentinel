from __future__ import annotations

import ast
import tempfile
import unittest
from pathlib import Path

from app.engine import analyze

ROOT = Path(__file__).resolve().parent.parent


def scan(source: str, filename: str = "sample.py", **kwargs):
    return analyze(mode="snippet", content=source, filename=filename, language=kwargs.pop("language", "auto"), **kwargs)


def categories(result: dict) -> set[str]:
    return {finding["category"] for finding in result["findings"]}


class PythonAnalyzerTests(unittest.TestCase):
    def test_dangerous_api_true_positives(self):
        cases = [
            ("result = eval(user_input)", "Dynamic EVAL"),
            ("import os\nos.system(command)", "command shell"),
            ("import subprocess\nsubprocess.run(command, shell=True)", "shell"),
            ("import pickle\npickle.loads(blob)", "deserialization"),
            ("import yaml\nyaml.load(document)", "YAML loader"),
            ("import requests\nrequests.get(url, verify=False)", "TLS"),
        ]
        for source, title in cases:
            with self.subTest(source=source):
                result = scan(source)
                self.assertIn("dangerous_api", categories(result))
                self.assertTrue(any(title.lower() in f["title"].lower() for f in result["findings"]))
                self.assertTrue(all(f["evidence"] and f["line"] >= 1 and f["confidence"] for f in result["findings"]))

    def test_safe_python_false_positives(self):
        source = '''import ast
import subprocess
import yaml
import requests
# eval(user_input) in a comment is not a call.
text = "os.system(command)"
value = ast.literal_eval(text)
data = yaml.safe_load(text)
response = requests.get("https://example.invalid")
subprocess.run(["git", "status"], shell=False)
'''
        result = scan(source)
        self.assertEqual([], result["findings"], result["findings"])

    def test_route_input_validation(self):
        source = '''from fastapi import FastAPI
app = FastAPI()
@app.get("/users/{user_id}")
async def find_user(user_id: str):
    return await db.execute("SELECT * FROM users WHERE id=" + user_id)
'''
        result = scan(source)
        self.assertIn("input_validation", categories(result))
        finding = next(f for f in result["findings"] if f["category"] == "input_validation")
        self.assertEqual("medium", finding["confidence"])
        self.assertEqual("CWE-89", finding["cwe"])

    def test_validated_route_does_not_trigger(self):
        source = '''from fastapi import FastAPI
app = FastAPI()
@app.get("/users/{user_id}")
async def find_user(user_id: str):
    identifier = int(user_id)
    return await db.execute("SELECT * FROM users WHERE id=?", (identifier,))
'''
        self.assertEqual([], scan(source)["findings"])

    def test_request_data_sources_are_tainted(self):
        source = '''@app.post("/lookup")
async def lookup(request):
    payload = request.data
    return await db.execute("SELECT * FROM users WHERE id=" + payload)
'''
        self.assertIn("input_validation", categories(scan(source)))

    def test_str_and_bool_are_not_general_validators(self):
        for conversion in ("str", "bool"):
            source = f'''@app.get("/users/{{user_id}}")
async def find_user(user_id: str):
    return await db.execute("SELECT * FROM users WHERE id=" + {conversion}(user_id))
'''
            with self.subTest(conversion=conversion):
                self.assertIn("input_validation", categories(scan(source)))

    def test_path_construction_alone_is_not_a_file_sink(self):
        source = '''from pathlib import Path
@app.get("/files/{name}")
async def find_file(name: str):
    return Path(name)
'''
        self.assertEqual([], scan(source)["findings"])

    def test_async_permission_true_positive_and_guarded_negative(self):
        risky = '''@app.delete("/users/{user_id}")
async def delete_user(user_id: str):
    await db.users.delete(user_id)
'''
        safe = '''@app.delete("/users/{user_id}")
async def delete_user(user_id: str, admin=Depends(require_admin)):
    await db.users.delete(user_id)
'''
        self.assertIn("async_permission", categories(scan(risky)))
        self.assertNotIn("async_permission", categories(scan(safe)))

    def test_syntax_error_is_an_analysis_gap_not_vulnerability(self):
        source = "def broken(:\n    pass"
        try:
            ast.parse(source)
        except SyntaxError as exc:
            expected_column = exc.offset
        result = scan(source)
        self.assertEqual(["analysis_gap"], list(categories(result)))
        self.assertEqual("low", result["findings"][0]["severity"])
        self.assertEqual(expected_column, result["findings"][0]["column"])

    def test_submitted_code_is_never_executed(self):
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "must-not-exist.txt"
            source = f"open({str(marker)!r}, 'w').write('executed')\n"
            scan(source)
            self.assertFalse(marker.exists())

    def test_result_is_deterministic(self):
        source = "import yaml\nvalue = yaml.load(text)\n"
        self.assertEqual(scan(source), scan(source))

    def test_input_validation_rejects_unknown_language(self):
        with self.assertRaises(ValueError):
            scan("pass", language="ruby")


class LexicalAndDependencyTests(unittest.TestCase):
    def test_js_dangerous_patterns(self):
        source = '''import { exec } from "child_process";
app.get("/run", (req, res) => {
  exec("git " + req.query.path);
  res.send(eval(req.query.value));
  element.innerHTML = req.body.html;
});
'''
        result = scan(source, "routes.ts", language="typescript")
        self.assertIn("dangerous_api", categories(result))
        self.assertIn("input_validation", categories(result))
        self.assertTrue(all(f["analyzer"] == "js_ts_lexical" for f in result["findings"]))
        self.assertTrue(any("lexical heuristic" in note for note in result["notes"]))

    def test_js_comments_strings_and_safe_patterns(self):
        source = '''// eval(input); element.innerHTML = input;
const sample = "exec(input)";
function render(input) { element.textContent = input; }
async function find(req, res) {
  const rows = await db.query("SELECT * FROM users WHERE id = $1", [req.query.id]);
  res.json(rows);
}
'''
        result = scan(source, "safe.js")
        self.assertEqual([], result["findings"], result["findings"])

    def test_js_template_literal_expression_is_scanned(self):
        source = '''import { exec } from "child_process";
app.get("/run", (req, res) => {
  exec(`git ${req.query.path}`);
});
'''
        result = scan(source, "routes.js")
        self.assertIn("dangerous_api", categories(result))
        self.assertIn("input_validation", categories(result))

    def test_commented_child_process_import_does_not_taint_exec(self):
        source = '''// const { exec } = require("child_process");
function run(value) { exec(value); }
'''
        result = scan(source, "safe.js")
        self.assertNotIn("dangerous_api", categories(result))

    def test_js_route_window_covers_long_handlers(self):
        source = 'app.delete("/users/:id", async (req, res) => {\n' + ''.join(
            f'  const value{index} = {index};\n' for index in range(24)
        ) + '  await database.users.delete(req.params.id);\n});'
        self.assertIn("async_permission", categories(scan(source, "long-route.js")))

    def test_js_async_permission(self):
        risky = '''app.delete("/users/:id", async (req, res) => {
  await database.users.delete(req.params.id);
});'''
        safe = '''app.delete("/users/:id", requireAuth, async (req, res) => {
  await database.users.delete(req.params.id);
});'''
        self.assertIn("async_permission", categories(scan(risky, "routes.js")))
        self.assertNotIn("async_permission", categories(scan(safe, "safe.js")))

    def test_dependency_signatures(self):
        risky = scan("pyyaml==5.3.1\nurllib3==1.26.0\n", "requirements.txt")
        self.assertEqual(2, len(risky["findings"]))
        self.assertEqual({"dependency"}, categories(risky))
        safe = scan("pyyaml==6.0.2\nurllib3==2.2.3\n", "requirements.txt")
        self.assertEqual([], safe["findings"])

    def test_package_dependency_signatures(self):
        risky = scan('{"dependencies":{"lodash":"4.17.20","axios":"1.5.1"}}', "package.json")
        self.assertEqual(2, len(risky["findings"]))
        safe = scan('{"dependencies":{"lodash":"4.17.21","axios":"1.7.9"}}', "package.json")
        self.assertEqual([], safe["findings"])


if __name__ == "__main__":
    unittest.main()
