const express = require('express');
function makeApi() {
  const router = express.Router();
  router.get('/items', (req, res) => res.json([]));
  return router;
}
function makeAdmin() {
  const router = express.Router();
  router.get('/stats', (req, res) => res.json([]));
  return router;
}
module.exports = { makeApi, makeAdmin };
