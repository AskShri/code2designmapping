const pool = require('../db');
exports.search = function search() {
  return async (req, res) => {
    const r = await pool.query('SELECT * FROM products WHERE name LIKE $1', [req.query.q]);
    res.json(r.rows);
  };
};
