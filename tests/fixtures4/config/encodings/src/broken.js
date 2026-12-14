const express = require("express");
const app = express();
app.get("/broken", (req, res) => {
  res.send(1)
// missing close
app.post("/after-error", (req, res) => res.send(2));
app.listen(3000);
