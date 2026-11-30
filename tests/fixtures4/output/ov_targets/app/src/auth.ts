export function requireAuth(req, res, next) {
  if (!req.header("authorization")) return res.status(401).end();
  next();
}
