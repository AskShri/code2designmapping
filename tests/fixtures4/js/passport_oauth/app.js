const express = require('express');
const passport = require('passport');
require('./config/passport');
const apiController = require('./controllers/api');

const app = express();
app.use(passport.initialize());

app.get('/api/github', apiController.getGithub);
app.get('/auth/github', passport.authenticate('github'));
app.get('/auth/github/callback', passport.authenticate('github', { failureRedirect: '/login' }), (req, res) => {
  res.redirect('/');
});
app.get('/auth/linkedin', passport.authenticate('linkedin'));
app.get('/auth/linkedin/callback', passport.authenticate('linkedin', { failureRedirect: '/login' }), (req, res) => {
  res.redirect('/');
});

app.listen(3000);
