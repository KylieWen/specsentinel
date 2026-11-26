import { exec } from "child_process";
import express from "express";

const app = express();

app.get("/run", (req, res) => {
  exec("git status " + req.query.path);
  res.send(eval(req.query.expression));
});

app.delete("/users/:id", async (req, res) => {
  await database.users.delete(req.params.id);
  res.json({ ok: true });
});

function render(input) {
  document.querySelector("#result").innerHTML = input;
}
