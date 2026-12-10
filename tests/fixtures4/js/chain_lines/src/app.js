const express = require('express');
const items = require('./items');
function requireAuth(req, res, next) { if (!req.headers.authorization) return res.sendStatus(401); next(); }
const app = express();
app
  .route('/r')
  .get((req, res) => res.send('g'))
  .post((req, res) => res.send('p'));
app.get(['/a', '/b'], (req, res) => res.send('ab'));
app.use('/items', items);
app.use(['/admin', '/internal'], requireAuth);
app.get('/admin/panel', (req, res) => res.send('panel'));
app.get('/open', (req, res) => res.send('open'));
app.listen(3000);
