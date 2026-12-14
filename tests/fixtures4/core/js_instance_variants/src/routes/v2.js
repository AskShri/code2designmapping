const express = require('express');
const ItemController = require('../controllers/ItemController');
const router = express.Router();
const controller = new ItemController();
router.get('/', (req, res) => controller.list(req, res));
module.exports = router;
