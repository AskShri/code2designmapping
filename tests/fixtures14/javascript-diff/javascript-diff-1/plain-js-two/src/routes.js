function register(app) {
  app.get('/health', (req, res) => res.json({ ok: true }));
  app.delete('/cache', (req, res) => res.json({ ok: true }));
}
module.exports = { register };
