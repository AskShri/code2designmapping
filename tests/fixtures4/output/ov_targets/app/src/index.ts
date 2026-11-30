import express from "express";
import { requireAuth } from "./auth";
import { ordersRouter } from "./orders/routes";

const app = express();
app.use(requireAuth);
app.use("/orders", ordersRouter);
app.listen(8080);
