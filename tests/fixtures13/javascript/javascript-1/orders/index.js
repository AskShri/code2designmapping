const express = require('express');
const axios = require('axios');
const app = express();
app.use(express.json());

const paymentsUrl = process.env.PAYMENTS_URL || 'http://localhost:4001';

app.post('/orders', async (req, res) => {
  const { data } = await axios.post(`${paymentsUrl}/charges`, { amount: req.body.amount });
  res.status(201).json(data);
});

app.get('/stock/:sku', async (req, res) => {
  const { data } = await axios.get(`${process.env.INVENTORY_URL ?? 'http://localhost:5000'}/stock/${req.params.sku}`);
  res.json(data);
});

app.listen(3000);
