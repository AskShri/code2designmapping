const express = require('express');
const stripe = require('stripe')(process.env.STRIPE_SECRET_KEY);

const app = express();
app.use(express.json());

async function postStripe(req, res) {
  const { stripeToken } = req.body;
  const charge = await stripe.charges.create({ currency: 'usd', source: stripeToken });
  res.json(charge);
}

async function postOrder(req, res) {
  const { cardToken } = req.body;
  const charge = await stripe.charges.create({ currency: 'usd', source: cardToken });
  res.json(charge);
}

app.post('/api/stripe', postStripe);
app.post('/api/orders', postOrder);

app.listen(3000);
