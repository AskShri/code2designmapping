const express = require("express");
const db = require("./db");
const app = express();
app.get("/users/:id", async (req, res) => {
  res.json(await db("users").where({ id: req.params.id }).first());
});
app.post("/tags", async (req, res) => {
  await db("tags").insert({ name: req.body.name });
  res.status(201).end();
});
app.get("/articles", async (req, res) => {
  res.json(await db.select("*").from("articles"));
});
app.listen(3000);
