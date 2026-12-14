import express from 'express';
import { getRepos } from './lib/index.js';
import { createCharge } from './billing.js';
const app = express();
app.use(express.json());
app.get('/repos/:user', async (req, res) => res.json(await getRepos(req.params.user)));
app.post('/pay', async (req, res) => res.json(await createCharge(req.body.amount, req.body.token)));
app.listen(3000);
