const express = require('express');
module.exports = function buildRoutes(api) {
  const router = express.Router();
  router.post('/orders', async (req, res) => {
    const r = await api.post('/internal/orders', req.body);
    res.json(r.data);
  });
  return router;
};
