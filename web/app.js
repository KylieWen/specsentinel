"use strict";

const $ = (selector) => document.querySelector(selector);
const state = { mode: "snippet", result: null, activeTab: "findings" };
const demoMode = new URLSearchParams(window.location.search).get("demo") === "1";
let demoData = null;
if (demoMode) document.querySelector(".offline-pill").textContent = "Static demo · no backend";

const samples = {
  vulnerable: {
    filename: "routes.py",
    language: "auto",
    source: `import os\nimport subprocess\nimport yaml\nfrom fastapi import FastAPI\n\napp = FastAPI()\n\n@app.post("/tools/run")\nasync def run_tool(command: str):\n    parsed = yaml.load(command)\n    os.system(parsed)\n    subprocess.run(parsed, shell=True)\n    return {"ok": True}\n\n@app.delete("/users/{user_id}")\nasync def delete_user(user_id: str):\n    await database.users.delete(user_id)\n    return {"deleted": user_id}\n`
  },
  safe: {
    filename: "safe_routes.py",
    language: "auto",
    source: `import ast\nimport subprocess\nimport yaml\nfrom fastapi import Depends, FastAPI\n\napp = FastAPI()\n\ndef require_admin(current_user):\n    if not current_user.is_admin:\n        raise PermissionError("admin required")\n    return current_user\n\n@app.post("/tools/run")\nasync def run_tool(command: str):\n    allowed = {"status": "status --short"}\n    if command not in allowed:\n        raise ValueError("unsupported tool")\n    return {"output": allowed[command]}\n\n@app.delete("/users/{user_id}")\nasync def delete_user(user_id: int, admin=Depends(require_admin)):\n    await database.users.delete(user_id)\n    return {"deleted": user_id}\n`
  },
  javascript: {
    filename: "routes.ts",
    language: "typescript",
    source: `import { exec } from "child_process";\nimport express from "express";\n\nconst app = express();\napp.get("/run", (req, res) => {\n  const command = req.query.cmd;\n  exec("git status " + command);\n  res.send(eval(req.query.expression));\n});\n\napp.delete("/users/:id", async (req, res) => {\n  await database.users.delete(req.params.id);\n  res.json({ ok: true });\n});\n\nfunction render(input) {\n  document.querySelector("#result").innerHTML = input;\n}\n`
  },
  diff: {
    filename: "routes.py",
    language: "auto",
    source: `diff --git a/routes.py b/routes.py\nindex 1111111..2222222 100644\n--- a/routes.py\n+++ b/routes.py\n@@ -1,5 +1,5 @@\n from fastapi import FastAPI\n \n app = FastAPI()\n \n @app.post("/preview")\n-async def preview(expression: str):\n-    return {"value": "not evaluated"}\n+async def preview(expression: str):\n+    return {"value": eval(expression)}\n`
  }
};

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function setMode(mode) {
  state.mode = mode;
  for (const value of ["snippet", "diff"]) {
    const button = $(`#mode-${value}`);
    button.classList.toggle("active", value === mode);
    button.setAttribute("aria-pressed", String(value === mode));
  }
  $("#source-input").placeholder = mode === "diff"
    ? "Paste a unified Git diff beginning with diff --git or --- / +++ headers…"
    : "Paste Python source, JavaScript/TypeScript, or a selected dependency manifest…";
  updateCount();
}

function updateCount() {
  const count = $("#source-input").value.length;
  $("#char-count").textContent = `${count.toLocaleString()} characters`;
}

function loadSample(key) {
  const sample = samples[key];
  if (!sample) return;
  $("#source-input").value = sample.source;
  $("#filename").value = sample.filename;
  $("#language").value = sample.language;
  setMode(key === "diff" ? "diff" : "snippet");
  $("#input-error").textContent = "";
  updateCount();
}

function switchTab(name) {
  state.activeTab = name;
  for (const tab of document.querySelectorAll(".tab")) {
    const active = tab.dataset.tab === name;
    tab.classList.toggle("active", active);
    tab.setAttribute("aria-selected", String(active));
  }
  for (const view of document.querySelectorAll(".tab-view")) {
    view.hidden = view.id !== `view-${name}`;
  }
}

function titleCase(value) {
  return value.replaceAll("_", " ").replace(/\b\w/g, (char) => char.toUpperCase());
}

function renderSummary(result) {
  const summary = result.summary;
  $("#risk-score").textContent = String(summary.risk_score);
  $("#risk-label").textContent = summary.risk_label.toUpperCase();
  $("#score-ring").className = `score-ring risk-${summary.risk_label}`;
  $("#score-ring").setAttribute("aria-label", `Risk score ${summary.risk_score} out of 100, ${summary.risk_label}`);
  $("#ring-progress").setAttribute("stroke-dashoffset", String(263.89 * (1 - summary.risk_score / 100)));
  $("#finding-tab-count").textContent = String(summary.finding_count);
  $("#patch-tab-count").textContent = String(result.patches.length);
  for (const severity of ["critical", "high", "medium", "low"]) {
    $(`#count-${severity}`).textContent = String(summary.counts[severity]);
  }
  if (summary.finding_count === 0) {
    $("#summary-title").textContent = "No matching risk patterns";
    $("#summary-subtitle").textContent = "A clear score is not a security guarantee. Review analyzer notes below.";
  } else {
    $("#summary-title").textContent = `${summary.finding_count} evidence-backed finding${summary.finding_count === 1 ? "" : "s"}`;
    $("#summary-subtitle").textContent = `${summary.counts.critical + summary.counts.high} high-priority · ${result.patches.length} review-only patch${result.patches.length === 1 ? "" : "es"}`;
  }
  const chips = $("#file-chips");
  chips.replaceChildren();
  for (const file of result.files) {
    const chip = element("span", "file-chip", file.path);
    chip.title = `${file.analyzer} · ${file.line_count} analyzed lines`;
    chips.append(chip);
  }
  $("#download-report").disabled = false;
}

function renderFindings(result) {
  const view = $("#view-findings");
  view.replaceChildren();
  const filter = $("#severity-filter").value;
  const findings = result.findings.filter((finding) => filter === "all" || finding.severity === filter);
  if (!findings.length) {
    const empty = element("div", "no-results");
    empty.append(element("strong", "", result.findings.length ? "No findings at this severity" : "No matching risk patterns"));
    empty.append(element("span", "", result.findings.length ? "Choose another severity filter." : "The selected analyzers found no supported patterns in the supplied change."));
    view.append(empty);
  }
  for (const finding of findings) {
    const card = element("article", `finding-card severity-${finding.severity}`);
    const top = element("div", "finding-top");
    const titleGroup = element("div");
    titleGroup.append(element("h3", "finding-title", finding.title));
    const badges = element("div", "badges");
    badges.append(element("span", "badge", finding.severity));
    badges.append(element("span", "badge", titleCase(finding.category)));
    badges.append(element("span", "badge analyzer", finding.analyzer === "python_ast" ? "Python AST" : finding.analyzer === "js_ts_lexical" ? "JS/TS lexical" : finding.analyzer));
    badges.append(element("span", `badge confidence-${finding.confidence}`, `${finding.confidence} confidence`));
    if (finding.cwe) badges.append(element("span", "badge", finding.cwe));
    titleGroup.append(badges);
    top.append(titleGroup, element("span", "finding-location", `${finding.file}:${finding.line}:${finding.column}`));
    card.append(top, element("p", "finding-message", finding.message));
    const evidence = element("pre", "evidence");
    evidence.append(element("code", "", finding.evidence));
    card.append(evidence);
    const recommendation = element("p", "recommendation");
    recommendation.append(element("strong", "", "Repair direction: "), document.createTextNode(finding.recommendation));
    card.append(recommendation);
    view.append(card);
  }
  const notes = element("details", "test-boundary");
  notes.append(element("summary", "", "Methodology & analyzer notes"));
  const list = element("ul");
  for (const note of result.notes) {
    const item = element("li");
    item.textContent = note;
    list.append(item);
  }
  notes.append(list);
  view.append(notes);
}

function diffLineClass(line) {
  if (line.startsWith("+") && !line.startsWith("+++")) return "diff-add";
  if (line.startsWith("-") && !line.startsWith("---")) return "diff-remove";
  if (line.startsWith("@@") || line.startsWith("---") || line.startsWith("+++")) return "diff-meta";
  return "";
}

function renderPatches(result) {
  const view = $("#view-patches");
  view.replaceChildren();
  if (!result.patches.length) {
    const empty = element("div", "no-results");
    empty.append(element("strong", "", "No automatic patch candidates"));
    empty.append(element("span", "", "Patches are intentionally limited to narrow Python cases. Follow the repair direction on each finding instead."));
    view.append(empty);
  }
  for (const patch of result.patches) {
    const card = element("article", "patch-card");
    const head = element("div", "patch-head");
    const heading = element("div");
    heading.append(element("h3", "", patch.title), element("p", "", `${patch.file} · review required`));
    const copy = element("button", "copy-button", "Copy diff");
    copy.type = "button";
    copy.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(patch.diff);
        copy.textContent = "Copied";
      } catch {
        copy.textContent = "Copy unavailable";
      }
      setTimeout(() => { copy.textContent = "Copy diff"; }, 1600);
    });
    head.append(heading, copy);
    const pre = element("pre", "diff-block");
    for (const line of patch.diff.split("\n")) {
      const row = element("span", diffLineClass(line), line || " ");
      row.append(document.createTextNode("\n"));
      pre.append(row);
    }
    card.append(head, pre, element("p", "patch-note", patch.notes));
    view.append(card);
  }
}

function renderTests(tests) {
  const view = $("#view-tests");
  view.replaceChildren();
  const dot = $("#test-tab-dot");
  dot.className = tests.status === "not_run" ? "" : tests.status;
  if (tests.status === "not_run") {
    const empty = element("div", "no-results");
    empty.append(element("strong", "", "Curated tests not run"));
    empty.append(element("span", "", "Enable “Run curated regression tests” before analysis, or run the full local test suite from the README."));
    view.append(empty);
  } else {
    const summary = element("div", `test-summary ${tests.status}`);
    const copy = element("div");
    copy.append(element("strong", "", tests.status === "passed" ? "Curated regression suite passed" : "Curated regression suite failed"));
    copy.append(element("p", "", (tests.selected_suites || []).join(" · ")));
    summary.append(copy, element("span", "test-count", `${tests.passed} / ${tests.case_count} passed`));
    view.append(summary);
    for (const test of tests.cases) {
      const row = element("div", "test-case");
      const label = element("code", "", test.id);
      const status = element("span", `test-status${test.passed ? "" : " failed"}`, test.passed ? "PASS" : "FAIL");
      row.append(label, status);
      view.append(row);
    }
  }
  view.append(element("p", "test-boundary", tests.boundary));
}

function renderResult(result) {
  state.result = result;
  $("#empty-state").hidden = true;
  $("#results-content").hidden = false;
  renderSummary(result);
  renderFindings(result);
  renderPatches(result);
  renderTests(result.tests);
  switchTab(state.activeTab);
}

async function analyzeChange() {
  const content = $("#source-input").value;
  if (!content.trim()) {
    $("#input-error").textContent = "Add a source snippet or unified diff first.";
    $("#source-input").focus();
    return;
  }
  if (content.length > 512000) {
    $("#input-error").textContent = "Input exceeds the 512,000 character limit.";
    return;
  }
  $("#input-error").textContent = "";
  $("#analyze-button").disabled = true;
  $("#analyze-label").textContent = "Analyzing…";
  $("#loading-overlay").hidden = false;
  try {
    if (demoMode) {
      if (!demoData) {
        const demoResponse = await fetch("./demo-data.json");
        if (!demoResponse.ok) throw new Error("Static demo data could not be loaded.");
        demoData = await demoResponse.json();
      }
      const key = Object.keys(samples).find((candidate) => samples[candidate].source === content);
      if (!key) throw new Error("The static demo supports bundled samples only. Run the local app for arbitrary input.");
      renderResult(demoData[key][$("#run-tests").checked ? "tested" : "plain"]);
      return;
    }
    const response = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        mode: state.mode,
        content,
        filename: $("#filename").value || "snippet.py",
        language: $("#language").value,
        run_tests: $("#run-tests").checked,
      }),
    });
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error || "Analysis failed.");
    renderResult(payload);
  } catch (error) {
    $("#input-error").textContent = error.message || "Could not reach the local server.";
  } finally {
    $("#analyze-button").disabled = false;
    $("#analyze-label").textContent = "Analyze change";
    $("#loading-overlay").hidden = true;
  }
}

$("#mode-snippet").addEventListener("click", () => setMode("snippet"));
$("#mode-diff").addEventListener("click", () => setMode("diff"));
$("#source-input").addEventListener("input", updateCount);
$("#source-input").addEventListener("keydown", (event) => {
  if ((event.ctrlKey || event.metaKey) && event.key === "Enter") {
    event.preventDefault();
    analyzeChange();
  }
});
$("#analyze-button").addEventListener("click", analyzeChange);
$("#severity-filter").addEventListener("change", () => { if (state.result) renderFindings(state.result); });
for (const button of document.querySelectorAll("[data-sample]")) {
  button.addEventListener("click", () => loadSample(button.dataset.sample));
}
for (const tab of document.querySelectorAll(".tab")) {
  tab.addEventListener("click", () => switchTab(tab.dataset.tab));
}
$("#file-input").addEventListener("change", async (event) => {
  const file = event.target.files[0];
  if (!file) return;
  if (file.size > 700000) {
    $("#input-error").textContent = "File exceeds the local input size limit.";
    return;
  }
  try {
    const text = await file.text();
    $("#source-input").value = text;
    $("#filename").value = file.name;
    $("#language").value = "auto";
    setMode(text.startsWith("diff --git") || /^--- [ab]\//m.test(text) ? "diff" : "snippet");
    $("#input-error").textContent = "";
  } catch {
    $("#input-error").textContent = "The selected file could not be read.";
  }
  event.target.value = "";
});
$("#download-report").addEventListener("click", () => {
  if (!state.result) return;
  const blob = new Blob([JSON.stringify(state.result, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = "specsentinel-report.json";
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});

updateCount();
if (demoMode) {
  loadSample("vulnerable");
  analyzeChange();
}
