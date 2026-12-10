const express = require('express');
const app = express();
app.post('/login', (req, res) => res.json({}));
app.listen(3000);
