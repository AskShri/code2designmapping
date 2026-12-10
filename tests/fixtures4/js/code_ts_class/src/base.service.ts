import { Pool } from 'pg';
export const pool = new Pool();
export class BaseService {
  constructor(protected table: string) {}
  async find(id: string) { return pool.query('SELECT * FROM orders WHERE id=$1', [id]); }
}
