const axios = require('axios');

async function chargeCard(token, amount) {
  const r = await axios.post('https://api.stripe.com/v1/charges', { source: token, amount });
  return r.data;
}

module.exports = { chargeCard };
