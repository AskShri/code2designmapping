const express = require('express');
const passport = require('passport');
const { makeApi, makeAdmin } = require('./routes');
const app = express();
const api = makeApi();
const admin = makeAdmin();
app.use('/api', api);
app.use('/admin', passport.authenticate('jwt', { session: false }), admin);
app.listen(3000);
