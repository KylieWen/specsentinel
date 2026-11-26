import { execFile } from "child_process";
import express from "express";

const app = express();
const allowed = new Set(["status", "log"]);

app.get("/run", (req, res) => {
  const action = req.query.action;
  if (typeof action !== "string" || !allowed.has(action)) {
    return res.status(400).json({ error: "unsupported action" });
  }
  execFile("git", [action], { shell: false }, (error, stdout) => {
    if (error) return res.status(500).json({ error: "command failed" });
    res.type("text/plain").send(stdout);
  });
});

app.delete("/users/:id", requireAuth, requireRole("admin"), async (req, res) => {
  await database.users.delete(req.params.id);
  res.json({ ok: true });
});

function render(input) {
  document.querySelector("#result").textContent = input;
}
