const express = require('express');
const passport = require('passport');
const routes = require('./routes');
const app = express();
app.use('/api', routes.publicRoutes());
app.use('/api/admin', passport.authenticate('jwt', { session: false }), routes.adminRoutes());
app.listen(3000);
