const express = require('express');
const { requireAuth } = require('./auth');
const guarded = require('./routes/guarded');
const open = require('./routes/open');
const late = require('./routes/late');
const app = express();
// Express runs the arguments of one use() call in order.
// 1. requireAuth, then the router: GET /guarded/a is guarded.
app.use('/guarded', requireAuth, guarded);
// 2. The router answers first, so GET /open/b never reaches requireAuth.
app.use('/open', open, requireAuth);
// 3. The same as 2, written over several lines: GET /late/c is not guarded.
app.use(
  '/late',
  late,
  requireAuth
);
// 4. One chained statement: /chain/before is registered before the middleware, /chain/after is behind it.
app.get('/chain/before', (req, res) => res.json({}))
  .use('/chain', requireAuth)
  .get('/chain/after', (req, res) => res.json({}));
app.listen(3000);
