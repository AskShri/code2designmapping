const pool = require('../db');
class StockService {
  async find() { const r = await pool.query('SELECT * FROM t_stock'); return r.rows; }
}
module.exports = StockService;
