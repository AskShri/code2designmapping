const pool = require('../db');
async function findAll() { return (await pool.query('SELECT * FROM users')).rows; }
async function create(u) { return pool.query('INSERT INTO users(name) VALUES($1)', [u.name]); }
module.exports = { findAll, create };
