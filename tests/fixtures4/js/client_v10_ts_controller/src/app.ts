import express from 'express';
import { createOrder } from './orders.controller';
const app = express();
app.post('/orders', createOrder);
app.listen(3000);
