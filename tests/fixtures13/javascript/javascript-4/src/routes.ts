import { Router } from 'express';
import passport from 'passport';

export function publicRoutes() {
  const router = Router();
  router.get('/products', (req, res) => res.json([]));
  router.get('/health', (req, res) => res.send('ok'));
  return router;
}

export function adminRoutes() {
  const router = Router();
  router.delete('/products/:id', (req, res) => res.sendStatus(204));
  router.get('/users', (req, res) => res.json([]));
  return router;
}
