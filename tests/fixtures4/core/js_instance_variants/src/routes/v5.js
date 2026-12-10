const express = require('express');
const StockService = require('../services/StockService');
const router = express.Router();
router.get('/', async (req, res) => {
  const svc = new StockService();
  res.json(await svc.find());
});
module.exports = router;
