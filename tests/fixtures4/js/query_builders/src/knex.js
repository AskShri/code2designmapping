const express = require('express');
const knex = require('knex')({ client: 'pg', connection: process.env.DATABASE_URL });
const app = express();
app.get('/k/orders', async (req, res) => res.json(await knex('orders').where({ status: 'paid' })));
app.get('/k/items', async (req, res) => res.json(await knex.select('*').from('order_items').limit(10)));
app.post('/k/orders', async (req, res) => res.json(await knex('orders').insert(req.body)));
app.listen(3001);
