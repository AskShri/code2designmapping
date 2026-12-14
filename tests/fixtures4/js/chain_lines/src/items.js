const express = require('express');
function requireAuth(req, res, next) { if (!req.headers.authorization) return res.sendStatus(401); next(); }
module.exports = express
  .Router()
  .get('/public', (req, res) => res.send('p'))
  .use(requireAuth)
  .get('/me', (req, res) => res.json({}));
