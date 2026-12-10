const express = require('express');
const app = express();

function isAuthenticated(req, res, next) {
  if (req.user) return next();
  res.redirect('/login');
}

app.get('/login', (req, res) => res.send('login form'));
app.post('/login', (req, res) => res.redirect('/'));
app.get('/signup', (req, res) => res.send('signup form'));
app.post('/reset/:token', (req, res) => res.redirect('/login'));
app.get('/logout', (req, res) => res.redirect('/'));
app.get('/account', isAuthenticated, (req, res) => res.send('account'));
app.post('/admin/export', (req, res) => res.send('export'));

app.listen(3000);
