import { Router } from 'express';

export function publicRoutes(db: any) {
  const router = Router();
  router.get('/products', async (req, res) => res.json(await db.products()));
  return router;
}

export function adminRoutes(db: any) {
  const router = Router();
  router.delete('/products/:id', (req, res) => res.sendStatus(204));
  router.get('/users', (req, res) => res.json([]));
  return router;
}
