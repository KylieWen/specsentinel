import { execFile } from "child_process";
app.get("/run", (req, res) => {
  execFile("git", ["status"]);
});
