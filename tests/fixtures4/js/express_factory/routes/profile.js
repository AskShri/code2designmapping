const pool = require('../db');
exports.profile = () =>
  async (req, res) => {
    const r = await pool.query('SELECT * FROM profiles WHERE id = $1', [req.query.id]);
    res.json(r.rows[0]);
  };
