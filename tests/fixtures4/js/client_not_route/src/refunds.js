const { Router } = require('express');
const { ApiClient } = require('@acme/backend-sdk');
const api = new ApiClient(process.env.BACKEND_URL);
const router = Router();
router.post('/', async (req, res) => {
  const r = await api.post('/internal/refunds', req.body);
  res.json(r.data);
});
module.exports = router;
