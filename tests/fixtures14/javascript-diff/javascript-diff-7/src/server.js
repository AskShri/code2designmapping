const express = require('express');
const basicAuth = require('express-basic-auth');
const app = express();
const admin = express();
admin.use(basicAuth({ users: { admin: process.env.ADMIN_PASSWORD } }));
admin.get('/dashboard', (req, res) => res.json({}));
app.use('/admin', admin);
app.get('/', (req, res) => res.send('hello'));
app.listen(3000);
