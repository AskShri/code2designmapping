const express = require('express');
const isAuth = require('./middleware/is-auth');
const app = express();
app.use(isAuth);
app.delete('/product/:id', (req, res) => res.json({ deleted: req.params.id }));
app.listen(3000);
