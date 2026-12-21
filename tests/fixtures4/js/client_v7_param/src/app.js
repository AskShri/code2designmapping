const express = require('express');
const axios = require('axios');
const buildRoutes = require('./routes');
const app = express();
app.use('/v1', buildRoutes(axios.create({ baseURL: process.env.BACKEND_URL })));
app.listen(3000);
