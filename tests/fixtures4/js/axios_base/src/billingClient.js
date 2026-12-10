const axios = require('axios');
module.exports = axios.create({ baseURL: 'https://billing.example.com/api', timeout: 5000 });
