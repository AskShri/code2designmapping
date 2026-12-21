const express = require('express');
const userService = require('./user.service');
const app = express();

app.post('/users', async (req, res) => {
  res.json(await userService.createUser(req.body));
});

app.patch('/users/:id', async (req, res) => {
  res.json(await userService.updateUserById(req.params.id, req.body));
});

app.delete('/users/:id', async (req, res) => {
  const found = await userService.getUserById(req.params.id);
  await found.remove();
  res.status(204).end();
});

app.listen(3000);
