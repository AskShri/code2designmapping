const jwt = require('jsonwebtoken');
// Usage: router.post("/orders", requireAuthDocumented, handler), or on an express.Router()
module.exports = function requireAuthDocumented(req, res, next) {
  try { req.user = jwt.verify(req.headers.authorization, process.env.JWT_SECRET); next(); }
  catch (e) { res.status(401).end(); }
};
