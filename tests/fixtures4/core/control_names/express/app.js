const express = require('express');
const app = express();
function requireAuth(req, res, next) { if (!req.user) return res.status(401).end(); next(); }
app.get('/items', requireAuth, (req, res) => res.json([]));
app.listen(3000);
