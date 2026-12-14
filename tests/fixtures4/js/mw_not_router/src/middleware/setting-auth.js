const jwt = require('jsonwebtoken');
module.exports = function requireAuthSetting(req, res, next) {
  try { req.user = jwt.verify(req.headers.authorization, req.app.get('jwtSecret')); next(); }
  catch (e) { res.status(401).end(); }
};
