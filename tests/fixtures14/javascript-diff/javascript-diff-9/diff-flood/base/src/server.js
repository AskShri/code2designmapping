const express = require('express');
const { Pool } = require('pg');
const pool = new Pool({ connectionString: process.env.DATABASE_URL });
const requireLogin = require('./auth');
const app = express();
app.use(express.json());
app.get('/users', requireLogin, async (req, res) => res.json((await pool.query('SELECT id, email, password_hash FROM users')).rows));
app.listen(3000);
