const app = express();
app.delete("/users/:id", requireAuth, requireRole("admin"), async (req, res) => {
  await database.users.delete(req.params.id);
  res.json({ ok: true });
});
