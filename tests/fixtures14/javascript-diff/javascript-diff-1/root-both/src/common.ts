import { Express, Request, Response } from 'express';
export function registerCommon(app: Express) {
  app.get('/ping', (req: Request, res: Response) => res.json({ ok: true }));
  app.post('/echo', (req: Request, res: Response) => res.json(req.body));
}
