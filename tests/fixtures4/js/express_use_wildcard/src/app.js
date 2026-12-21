const express = require('express');
const jwt = require('jsonwebtoken');
const app = express();
function requireAuth(req, res, next) { jwt.verify(req.headers.authorization, process.env.JWT_SECRET); next(); }
app.get('/health', (req, res) => res.send('ok'));   // expected: no controls
app.use('/api/*', requireAuth);
app.get('/api/me', (req, res) => res.json({}));     // expected: authn
app.use('*', requireAuth);
app.get('/home', (req, res) => res.send('h'));      // expected: authn
app.listen(3000);
