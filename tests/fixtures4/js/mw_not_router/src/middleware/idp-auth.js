const axios = require('axios');
const api = axios.create({ baseURL: process.env.IDP_URL });
module.exports = async function requireAuthIdp(req, res, next) {
  try { req.user = (await api.post('/introspect', { token: req.headers.authorization })).data; next(); }
  catch (e) { res.status(401).end(); }
};
