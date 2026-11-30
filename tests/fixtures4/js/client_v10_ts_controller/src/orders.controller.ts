import { Request, Response } from 'express';
import { ApiClient } from './ApiClient';
const api = new ApiClient(process.env.BACKEND_URL!);
export async function createOrder(req: Request, res: Response) {
  const r = await api.post('/internal/orders', req.body);
  res.json(r.data);
}
