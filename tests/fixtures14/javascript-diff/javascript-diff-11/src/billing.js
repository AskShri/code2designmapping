import { request } from './lib/index.js';
const STRIPE_API = 'https://api.stripe.com/v1';
export const createCharge = (amount, token) =>
  request({ url: `${STRIPE_API}/charges`, method: 'POST', body: { amount, source: token }, headers: { Authorization: `Bearer ${process.env.STRIPE_KEY}` } });
