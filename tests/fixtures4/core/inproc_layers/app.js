const express = require('express');
const { createOrder } = require('./service');
const { lookup } = require('./helpers');

const app = express();
app.use(express.json());

app.post('/orders', async (req, res) => {
  const order = await createOrder(req.body);
  res.status(201).json(order);
});

app.get('/orders/:id', async (req, res) => {
  res.json(await lookup(req.params.id));
});

app.listen(3000);
