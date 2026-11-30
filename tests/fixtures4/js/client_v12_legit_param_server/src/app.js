const express = require('express');
const server = express();
require('./routes')(server);
server.listen(3000);
