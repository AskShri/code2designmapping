const express = require('express');
const { Pool } = require('pg');
const pool = new Pool({ connectionString: process.env.DATABASE_URL });
const app = express();
function requireAuth(req, res, next) { if (!req.headers.authorization) return res.status(401).end(); next(); }
app.get('/users', requireAuth, async (req, res) => {
  const { rows } = await pool.query('SELECT id, email FROM users');
  res.json(rows);
});
app.listen(3000);
