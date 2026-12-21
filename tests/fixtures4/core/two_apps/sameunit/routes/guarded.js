const router = require('express').Router();
function requireAuth(req, res, next) { if (!req.headers.authorization) return res.status(401).end(); next(); }
router.get('/users', requireAuth, (req, res) => res.json([]));
module.exports = router;
