import express from 'express';
import { OrderService } from './order.service';
const app = express();
const orders = new OrderService();
app.get('/orders/:id', async (req, res) => res.json(await orders.find(req.params.id)));
app.post('/orders', async (req, res) => res.json(await orders.create(req.body)));
app.listen(3000);
