const axios = require('axios');
module.exports = axios.create({ baseURL: process.env.BACKEND_URL });
