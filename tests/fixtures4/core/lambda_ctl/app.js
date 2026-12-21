const express = require('express');
const { z } = require('zod');
const app = express();
const Body = z.object({ n: z.number() });
app.post('/a', async (req, res) => {
  await Promise.resolve().then(() => {
    Body.parse(req.body);
  });
  res.json({});
});
app.post('/b', async (req, res) => {
  Body.parse(req.body);
  res.json({});
});
app.listen(3000);
