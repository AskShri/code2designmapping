const Stripe = require("stripe");
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY);

exports.chargeCard = async (cardToken, amountCents) => {
  return stripe.charges.create({ amount: amountCents, currency: "usd", source: cardToken });
};
