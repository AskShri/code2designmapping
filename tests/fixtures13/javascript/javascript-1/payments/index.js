const express = require('express');
const app = express();
app.use(express.json());
app.post('/charges', (req, res) => res.status(201).json({ id: 'ch_1' }));
app.listen(4001);
