const express = require("express");
const controllers = require("./controllers");

const app = express();
app.use(express.json());
app.post("/orders", controllers.postOrder);
app.post("/login", controllers.postLogin);
app.listen(3000);
