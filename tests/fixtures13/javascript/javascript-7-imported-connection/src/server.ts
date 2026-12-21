import 'reflect-metadata';
import express from 'express';
import { Container } from 'typedi';
import di from './loaders/di';
import { AccountService } from './services/accounts';
di();
const app = express();
app.get('/accounts/:id', async (req, res) => {
  const svc = Container.get(AccountService);
  res.json(await svc.byId(req.params.id));
});
app.listen(3000);
