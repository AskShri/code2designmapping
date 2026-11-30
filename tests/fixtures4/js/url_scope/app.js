const express = require('express');
const app = express();
async function getJson(target) {
  const url = target;
  return (await fetch(url)).json();
}
app.get('/weather', async (req, res) => {
  const url = `https://api.weather.example.com/v1/now?key=${process.env.WEATHER_KEY}`;
  res.json(await (await fetch(url)).json());
});
app.get('/news', async (req, res) => {
  const apiKey = process.env.NEWS_KEY;
  const url = `https://api.news.example.org/top?apiKey=${apiKey}`;
  res.json(await (await fetch(url)).json());
});
app.get('/books', async (req, res) => {
  const base = 'https://books.example.net';
  const url = `${base}/v3/query?q=${req.query.q}`;
  res.json(await (await fetch(url, { headers: { Authorization: `Bearer ${req.user.token}` } })).json());
});
app.get('/proxy', async (req, res) => {
  res.json(await getJson(req.query.u));
});
app.listen(3000);
