const express = require('express');
module.exports = function makeAdmin(db) {
  const r = express.Router();
  r.get('/stats', (req, res) => res.json(db.stats()));
  return r;
};
