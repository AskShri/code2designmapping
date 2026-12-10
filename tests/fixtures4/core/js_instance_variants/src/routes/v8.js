const express = require('express');
const pool = require('../db');
const router = express.Router();
class LocalController {
  async list(req, res) { const r = await pool.query('SELECT * FROM t_local'); res.json(r.rows); }
}
const local = new LocalController();
router.get('/', local.list);
module.exports = router;
