const express = require('express');
const { expressjwt } = require('express-jwt');
const app = express();
const api = express.Router();
api.post('/login', (req, res) => res.json({ token: 'x' }));
api.get('/me', (req, res) => res.json({}));
// express-unless README: useOriginalUrl false matches against req.url, which is relative to the mount point
app.use('/api', expressjwt({ secret: process.env.S, algorithms: ['HS256'] }).unless({ path: ['/login'], useOriginalUrl: false }), api);
app.listen(3000);
