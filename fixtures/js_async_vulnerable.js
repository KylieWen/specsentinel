const app = express();
app.delete("/users/:id", async (req, res) => {
  await database.users.delete(req.params.id);
  res.json({ ok: true });
});
