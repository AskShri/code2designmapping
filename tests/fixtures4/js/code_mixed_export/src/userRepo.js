const { Pool } = require('pg');
const pool = new Pool();
async function findAll() { return (await pool.query('SELECT * FROM users')).rows; }
module.exports = { pool, findAll };
