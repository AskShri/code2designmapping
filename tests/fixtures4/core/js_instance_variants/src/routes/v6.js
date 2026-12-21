const express = require('express');
const stock = require('../controllers/StockController');
const router = express.Router();
router.get('/', stock.list);
module.exports = router;
