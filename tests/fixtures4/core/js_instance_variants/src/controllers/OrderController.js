import pool from '../db';
export class OrderController {
  async list(req, res) { const r = await pool.query('SELECT * FROM t_orders'); res.json(r.rows); }
}
