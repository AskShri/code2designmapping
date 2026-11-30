const express = require("express");
const { Pool } = require("pg");
const Stripe = require("stripe");

const pool = new Pool({ connectionString: process.env.DATABASE_URL });
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY);
const app = express();
app.use(express.json());

app.post("/orders", async (req, res) => {
  const charge = await stripe.charges.create({ amount: req.body.amount, currency: "usd", source: req.body.cardToken });
  const { rows } = await pool.query("INSERT INTO orders (customer_email, charge_id) VALUES ($1, $2) RETURNING *", [req.body.customerEmail, charge.id]);
  res.status(201).json(rows[0]);
});

app.listen(8080);
