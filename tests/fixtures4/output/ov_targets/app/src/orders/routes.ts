import { Router } from "express";
import { Pool } from "pg";

const pool = new Pool({ connectionString: process.env.DATABASE_URL });
export const ordersRouter = Router();

ordersRouter.post("/", async (req, res) => {
  const { rows } = await pool.query("INSERT INTO orders (customer_email, total_cents) VALUES ($1, $2) RETURNING *", [req.body.email, req.body.total]);
  res.status(201).json(rows[0]);
});
