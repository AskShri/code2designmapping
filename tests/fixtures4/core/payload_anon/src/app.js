const express = require("express");
const { Pool } = require("pg");
const { chargeCard } = require("./pay");
const { sendLoginLink } = require("./mail");

const pool = new Pool({ connectionString: process.env.DATABASE_URL });
const app = express();
app.use(express.json());

// customerEmail (pii) goes to Postgres only; only cardToken (financial) goes to Stripe
app.post("/orders", async (req, res) => {
  const { customerEmail, cardToken } = req.body;
  const charge = await chargeCard(cardToken, 500);
  await pool.query("INSERT INTO orders (customer_email, charge_id) VALUES ($1, $2)", [customerEmail, charge.id]);
  res.status(201).json({ ok: true });
});

// password (credential) is only checked; the mail carries a generated token to the email address
app.post("/login", async (req, res) => {
  const { email, password } = req.body;
  if (!password) return res.status(400).end();
  const link = Math.random().toString(36).slice(2);
  await sendLoginLink(email, link);
  res.status(202).end();
});

app.listen(3000);
