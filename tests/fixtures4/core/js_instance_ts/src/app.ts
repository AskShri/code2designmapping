import express from 'express';
import t1 from './routes/t1';
import { UserRoute } from './routes/t2';
const app = express();
app.use('/t1', t1);
app.use('/t2', new UserRoute().router);
app.listen(3000);
