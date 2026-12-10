const express = require('express');
const app = express();

function save(req, res) {
  res.json({ ok: true });
}

app.get('/zebra', save);
app.post('/apple', save);

app.listen(3000);
