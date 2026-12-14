const https = require('https');
const axios = require('axios');

async function notify(msg) {
  return axios.post('https://hooks.example.com/notify', { msg }, { httpsAgent: new https.Agent({ rejectUnauthorized: false }) });
}
module.exports = { notify };
