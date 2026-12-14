const express = require('express');
const ItemController = require('../controllers/ItemController');
const router = express.Router();
const controller = new ItemController();
router.get('/', controller.list);
router.post('/audit', (req, res) => controller.audit(req, res));
router.get('/bound', controller.list.bind(controller));
module.exports = router;
