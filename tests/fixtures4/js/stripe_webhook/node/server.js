const express = require('express');
const stripe = require('stripe')(process.env.STRIPE_SECRET_KEY);
const app = express();

app.post('/webhook', express.raw({ type: 'application/json' }), (req, res) => {
  const sig = req.headers['stripe-signature'];
  let event;
  try {
    event = stripe.webhooks.constructEvent(req.body, sig, process.env.STRIPE_WEBHOOK_SECRET);
  } catch (err) {
    return res.sendStatus(400);
  }
  res.json({ received: event.type });
});

app.post('/charge', async (req, res) => {
  const pi = await stripe.paymentIntents.create({ amount: 100, currency: 'usd' });
  res.json({ id: pi.id });
});

app.listen(4242);
