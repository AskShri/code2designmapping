import { Router } from 'express';
import { OrderController } from '../controllers/OrderController';
const router = Router();
const orders = new OrderController();
router.get('/', orders.list);
export default router;
