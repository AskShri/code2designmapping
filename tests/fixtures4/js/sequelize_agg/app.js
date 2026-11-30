const express = require("express");
const users = require("./controllers/user.controller");
const orders = require("./controllers/order.controller");
const app = express();
app.post("/api/auth/signup", users.signup);
app.get("/api/orders", orders.list);
app.listen(8080);
