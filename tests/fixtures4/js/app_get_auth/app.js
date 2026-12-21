const express = require("express");
const isAuth = require("./middleware/is-auth");
const app = express();
app.set("jwtSecret", process.env.JWT_SECRET);
app.use(isAuth);
app.get("/orders", (req, res) => res.json([]));
app.listen(3000);
