module.exports = function (server) {
  server.get('/ping', function (req, res, next) { res.send('pong'); return next(); });
  server.post('/echo', (req, res) => res.send(req.body));
};
