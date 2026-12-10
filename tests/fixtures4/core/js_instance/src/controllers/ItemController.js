const pool = require('../db');
class ItemController {
  async list(req, res) { const r = await pool.query('SELECT * FROM items'); res.json(r.rows); }
  async audit(req, res) { await pool.query('INSERT INTO audit_log(msg) VALUES($1)', [req.body.msg]); res.sendStatus(201); }
}
module.exports = ItemController;
