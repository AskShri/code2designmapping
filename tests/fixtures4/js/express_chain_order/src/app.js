const express = require('express');
const jwt = require('jsonwebtoken');
const app = express();
const router = express.Router();
function requireAuth(req, res, next) { jwt.verify(req.headers.authorization, process.env.JWT_SECRET); next(); }
router
  .get('/public', (req, res) => res.send('p'))     // registered before .use(requireAuth): NOT authenticated
  .use(requireAuth)
  .get('/private', (req, res) => res.json({}));    // registered after: authenticated
app.use('/c', router);
app.listen(3000);
