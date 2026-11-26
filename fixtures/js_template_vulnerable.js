import { exec } from "child_process";
app.get("/run", (req, res) => {
  exec(`git ${req.query.path}`);
});
