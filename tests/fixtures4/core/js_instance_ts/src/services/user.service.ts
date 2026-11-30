import { pool } from '../db';
export class UserService {
  public async findAll() { const r = await pool.query('SELECT * FROM t_users'); return r.rows; }
}
