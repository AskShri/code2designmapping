const EventEmitter = require('events');
const pool = require('./db');
class AuditBus extends EventEmitter {
  emit(ev, x) { pool.query('INSERT INTO audit_bus(x) VALUES($1)', [x]); return super.emit(ev, x); }
}
module.exports = AuditBus;
