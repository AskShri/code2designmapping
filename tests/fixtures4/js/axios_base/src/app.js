const express = require('express');
const axios = require('axios');
const billing = require('./billingClient');
const app = express();
const payments = axios.create({ baseURL: 'https://payments.example.com' });
const geo = axios.create({ baseURL: process.env.GEO_API_URL });
const GITHUB_API = 'https://api.github.com';
const WEATHER = `https://api.weather.example.com/v1`;

app.post('/pay', async (req, res) => {
  const r = await payments.post('/charges', { amount: req.body.amount });
  res.json(r.data);
});
app.get('/geo', async (req, res) => {
  const r = await geo.get(`/lookup?ip=${req.ip}`);
  res.json(r.data);
});
app.post('/invoices', async (req, res) => {
  const r = await billing.post('/invoices', req.body);
  res.json(r.data);
});
app.get('/invoices/:id', async (req, res) => {
  const r = await billing.get(`https://billing.example.com/api/invoices/${req.params.id}`);
  res.json(r.data);
});
app.get('/gh/:u', async (req, res) => {
  const r = await fetch(`${GITHUB_API}/users/${req.params.u}`);
  res.json(await r.json());
});
app.get('/weather', async (req, res) => {
  const r = await axios.get(WEATHER + '/today');
  res.json(r.data);
});
app.get('/static-asset', async (req, res) => {
  const r = await fetch('/assets/logo.png');
  res.send(await r.text());
});
app.get('/books', async (req, res) => {
  const url = 'https://books.example.com/lists/current.json';
  const r = await fetch(url);
  res.json(await r.json());
});
app.get('/stocks', async (req, res) => {
  const url = `https://stocks.example.com/query?symbol=MSFT&apikey=${process.env.STOCKS_KEY}`;
  const r = await fetch(url);
  res.json(await r.json());
});
app.listen(3000);
