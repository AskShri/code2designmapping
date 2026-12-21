import express from 'express';
export function registerPublic(app: express.Application) {
  app.get('/status', (req, res) => res.json({ ok: true }));
}
export function registerAdmin(app: express.Application) {
  app.get('/dashboard', (req, res) => res.json({ ok: true }));
}
