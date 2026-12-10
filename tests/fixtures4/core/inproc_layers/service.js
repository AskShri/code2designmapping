const { Pool } = require('pg');
const { chargeCard } = require('./payments');

const pool = new Pool();

async function createOrder(input) {
  const charge = await chargeCard(input.cardToken, input.total);
  const { rows } = await pool.query('INSERT INTO orders (charge_id, total) VALUES ($1, $2) RETURNING *', [charge.id, input.total]);
  return rows[0];
}

async function getOrder(id) {
  const { rows } = await pool.query('SELECT * FROM orders WHERE id = $1', [id]);
  return rows[0];
}

module.exports = { createOrder, getOrder };
