import { Express, Request, Response } from 'express';
export function registerAdminRoutes(app: Express) {
  app.get('/dashboard', (req: Request, res: Response) => res.json({ ok: true }));
  app.post('/users/:id/ban', (req: Request, res: Response) => res.sendStatus(204));
}
