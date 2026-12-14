const express = require('express');
const { requestLogger, requireApiKey, healthRouter } = require('./middleware');
const app = express();
app.use('/api', requestLogger());
app.use('/api', requireApiKey());
app.get('/api/orders', (req, res) => res.json([]));
app.use(healthRouter());
app.listen(3000);
