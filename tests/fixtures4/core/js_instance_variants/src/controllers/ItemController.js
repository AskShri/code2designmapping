const pool = require('../db');
class ItemController {
  async list(req, res) { const r = await pool.query('SELECT * FROM t_items'); res.json(r.rows); }
  async audit(req, res) { await pool.query('INSERT INTO t_audit(msg) VALUES($1)', [req.body.msg]); res.sendStatus(201); }
}
module.exports = ItemController;
