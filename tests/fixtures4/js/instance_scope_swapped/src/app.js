const express = require('express');
const PDFDocument = require('pdfkit');
const { User, Order } = require('./models');
const app = express();

function report(req, res) {
  const doc = new PDFDocument();
  doc.save();
  doc.pipe(res);
  doc.end();
}

async function payOrder(req, res) {
  const doc = await Order.findById(req.params.id);
  doc.total = 0;
  await doc.save();
  res.json(doc);
}

async function renameUser(req, res) {
  const doc = await User.findById(req.params.id);
  doc.email = req.body.email;
  await doc.save();
  res.json(doc);
}

app.post('/users/:id', renameUser);
app.post('/orders/:id', payOrder);
app.get('/report', report);
app.listen(3000);
