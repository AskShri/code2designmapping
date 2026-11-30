const pool = require('../db');
class StaticController {
  static async list(req, res) { const r = await pool.query('SELECT * FROM t_static'); res.json(r.rows); }
}
module.exports = StaticController;
