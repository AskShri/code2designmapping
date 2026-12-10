const express = require('express');
const { router, adminRoutes } = require('./routes');
const app = express();
app.use('/main', router);
app.use('/admin', adminRoutes());
app.listen(3000);
