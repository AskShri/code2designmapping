const express = require('express');
const items = require('./routes/items');
const app = express();
app.use(
  '/api',
  // TODO: add authentication here
  items
);
app.listen(3000);
