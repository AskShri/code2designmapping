const express = require('express');
const { itemController } = require('../container');
const router = express.Router();
router.post('/', itemController.audit);
module.exports = router;
