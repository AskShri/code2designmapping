const express = require('express');
const Redis = require('ioredis');
const redis = new Redis(process.env.REDIS_URL);
const app = express();
app.get('/items/:id', async (req, res) => {
  res.json(await redis.get('item:' + req.params.id));
});
app.listen(3000);
