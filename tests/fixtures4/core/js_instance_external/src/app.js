const express = require('express');
const EventEmitter = require('events');
const { Svc, Other } = require('./Svc');
const app = express();
const svc = new Svc();
const ee = new EventEmitter();
app.get('/emit', (req, res) => { ee.emit('x', 1); res.end(); });
function make(svc) { return (req, res) => svc.list(); }
app.get('/shadow', make(new Other()));
app.get('/ok', (req, res) => svc.list());
app.listen(3000);
