const pool = require('../db');
exports.login = function login() {
  return async (req, res) => {
    const r = await pool.query('SELECT id FROM users WHERE email = $1', [req.body.email]);
    res.json(r.rows[0]);
  };
};
