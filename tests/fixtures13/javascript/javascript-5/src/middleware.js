const { Router } = require('express');
function requestLogger() {
  return (req, res, next) => { console.log(req.method, req.url); next(); };
}
function requireApiKey() {
  return (req, res, next) => req.get('x-api-key') === process.env.API_KEY ? next() : res.sendStatus(401);
}
function healthRouter() {
  const router = Router();
  router.get('/healthz', (req, res) => res.send('ok'));
  return router;
}
module.exports = { requestLogger, requireApiKey, healthRouter };
