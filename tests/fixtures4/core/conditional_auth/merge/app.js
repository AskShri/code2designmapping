const express = require('express');
const { requireAuth } = require('./mw');
const app = express();
const admin = express.Router();
admin.use(requireAuth);
admin.get('/a', (req, res) => res.json({}));
const beta = express.Router();
if (process.env.BETA_AUTH === 'on') {
  beta.use(requireAuth);
}
beta.get('/b', (req, res) => res.json({}));
app.use('/admin', admin);
app.use('/beta', beta);
app.listen(3000);
