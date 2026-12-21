const express = require('express');
const api = require('./api');
const app = express();
app.post('/orders', async (req, res) => {
  const r = await api.post('/internal/orders', req.body);
  res.json(r.data);
});
app.use('/refunds', require('./refunds'));
app.listen(3000);
