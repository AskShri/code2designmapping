const express = require('express');
const { Pool } = require('pg');
const pool = new Pool();
const app = express();
async function listA(req, res) {
  res.json((await pool.query('SELECT * FROM items')).rows.map(r => r.id));
}
async function listB(req, res) {
  res.json((await pool.query('SELECT * FROM items')).rows);
}
app.get('/a', listA);
app.get('/b', listB);
app.get('/c', async (req, res) => {
  const rows = await Promise.all([1, 2].map(id => pool.query('SELECT * FROM users WHERE id=$1', [id])));
  res.json(rows);
});
app.listen(3000);
