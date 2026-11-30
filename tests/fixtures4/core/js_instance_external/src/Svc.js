const pool = require('./db');
class Svc { list() { return pool.query('SELECT * FROM secrets'); } }
class Other { list() { return pool.query('SELECT * FROM public_items'); } }
module.exports = { Svc, Other };
