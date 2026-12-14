const express = require('express');
const ItemController = require('../controllers/ItemController');
const router = express.Router();
const controller = new ItemController();
router.get('/', controller.list.bind(controller));
module.exports = router;
