const { Router } = require('express');
const basicAuth = require('express-basic-auth');
const router = Router();
router.get('/top', (req, res) => res.json([]));

function adminRoutes() {
  const router = Router();
  router.use(basicAuth({ users: { a: 'b' } }));
  router.get('/secret', (req, res) => res.end());
  return router;
}
module.exports = { router, adminRoutes };
