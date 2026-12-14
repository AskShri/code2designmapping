import { BaseService, pool } from './base.service';
export class OrderService extends BaseService {
  constructor() { super('orders'); }
  async create(o: any) { return pool.query('INSERT INTO orders(total) VALUES($1)', [o.total]); }
}
