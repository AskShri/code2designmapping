import express from 'express';
export function registerStats(app: express.Application) {
  app.get('/stats', (req, res) => res.json({ ok: true }));
}
