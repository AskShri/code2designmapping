const express = require('express');
const userRepo = require('./userRepo');
const app = express();
app.get('/users', async (req, res) => res.json(await userRepo.findAll()));
app.listen(3000);
