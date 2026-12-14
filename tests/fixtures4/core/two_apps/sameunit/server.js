const express = require('express');
const app = express();
const open = require('./routes/open');
const guarded = require('./routes/guarded');
app.use('/', open);
app.use('/', guarded);
app.listen(3000);
