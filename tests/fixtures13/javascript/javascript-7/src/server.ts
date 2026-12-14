import 'reflect-metadata';
import express from 'express';
import { Container } from 'typedi';
import di from './loaders/di';
import { UserService } from './services/users';
import { UserModel } from './models/user';
di();
const app = express();
app.get('/users/:id', async (req, res) => {
  const svc = Container.get(UserService);
  res.json(await svc.byId(req.params.id));
});
app.get('/direct/:id', async (req, res) => {
  res.json(await UserModel.get(req.params.id));
});
app.listen(3000);
