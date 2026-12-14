const express = require('express');

const publicRoutes = () => {
  const r = express.Router();
  r.get('/products', (req, res) => res.json([]));
  return r;
};

const adminRoutes = () => {
  const r = express.Router();
  r.delete('/products/:id', (req, res) => res.sendStatus(204));
  return r;
};
module.exports = { publicRoutes, adminRoutes };
