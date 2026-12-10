const express = require('express');
const StaticController = require('../controllers/StaticController');
const router = express.Router();
router.get('/', StaticController.list);
module.exports = router;
