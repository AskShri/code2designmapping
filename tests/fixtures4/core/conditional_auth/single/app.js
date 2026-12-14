const express = require('express');
const passport = require('passport');
const { Pool } = require('pg');

const pool = new Pool();
const app = express();
app.use(express.json());
if (process.env.AUTH === 'on') {
  app.use(passport.authenticate('jwt', { session: false }));
}
app.post('/users', async (req, res) => {
  const { email, password } = req.body;
  await pool.query('INSERT INTO users (email, password) VALUES ($1, $2)', [email, password]);
  res.status(201).end();
});
app.listen(3000);
