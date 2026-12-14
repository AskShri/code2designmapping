const express = require('express');
const jwt = require('jsonwebtoken');
const earlyRouter = require('./routes/early');
const lateRouter = require('./routes/late');
const app = express();
function requireAuth(req, res, next) { jwt.verify(req.headers.authorization, process.env.JWT_SECRET); next(); }
app.use('/early', requireAuth, earlyRouter);   // middleware before the router: GET /early/list is authenticated
app.use('/late', lateRouter, requireAuth);     // middleware after the router: GET /late/list is NOT authenticated
app.listen(3000);
