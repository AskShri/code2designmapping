const express = require('express');
const jwt = require('jsonwebtoken');
const app = express();
const admin = express.Router();
function requireAuth(req, res, next) { jwt.verify(req.headers.authorization, process.env.JWT_SECRET); next(); }
function requireRole(role) { return (req, res, next) => next(); }
function loadUser(req, res, next) { next(); }
app.get('/health', (req, res) => res.send('ok'));    // expected: no controls
admin.all('*', requireRole('admin'));                // pass-through middleware, not a route
admin.get('/stats', (req, res) => res.json({}));     // expected: authz requireRole
app.use('/admin', admin);
app.all('/api/*', requireAuth, loadUser);            // Express docs idiom; not a route
app.get('/api/me', (req, res) => res.json({}));      // expected: authn requireAuth
app.all('*', requireAuth);                           // not a route
app.get('/home', (req, res) => res.send('h'));       // expected: authn requireAuth
app.listen(3000);
