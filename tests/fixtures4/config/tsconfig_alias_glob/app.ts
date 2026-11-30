import express from "express";
import { db } from "@/lib/db";
import prisma from "@/lib/prisma";
const app = express();
app.get("/posts", async (req, res) => {
  res.json(await db.post.findMany());
});
app.get("/users", async (req, res) => {
  res.json(await prisma.user.findMany());
});
app.listen(3000);
