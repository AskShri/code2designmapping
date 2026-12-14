const express = require('express');
const { z } = require('zod');
const Redis = require('ioredis');
const auth = require('./auth');

const redis = new Redis(process.env.REDIS_URL);
const Profile = z.object({ email: z.string().email(), address: z.string() });

const app = express();
app.get('/hc', (req, res) => res.send('ok'));
app.post('/api/login', (req, res) => res.json({}));
app.post('/api/profile', auth, async (req, res) => {
  const body = Profile.parse(req.body);
  await redis.set(`profile:${body.email}`, JSON.stringify(body));
  res.json(body);
});
app.listen(3000);
