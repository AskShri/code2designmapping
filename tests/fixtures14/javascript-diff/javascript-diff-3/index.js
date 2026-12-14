const express = require('express');
const twilio = require('twilio');
const { webhook } = require('twilio');
const config = require('./config');
const app = express();
app.use(express.urlencoded({ extended: false }));

const shouldValidate = process.env.NODE_ENV === 'production';

app.post('/a-env', twilio.webhook({ validate: process.env.NODE_ENV === 'production' }), (req, res) => res.send('<Response/>'));
app.post('/b-var', twilio.webhook({ validate: shouldValidate }), (req, res) => res.send('<Response/>'));
app.post('/c-cfg', twilio.webhook({ validate: config.twilio.validate }), (req, res) => res.send('<Response/>'));
app.post('/d-destructured', webhook({ validate: false }), (req, res) => res.send('<Response/>'));
app.post('/e-spread', twilio.webhook({ ...config.twilio }), (req, res) => res.send('<Response/>'));
app.post('/f-cfgobj', twilio.webhook(config.twilio), (req, res) => res.send('<Response/>'));
app.post('/g-ok', twilio.webhook(), (req, res) => res.send('<Response/>'));
app.post('/h-token-false', twilio.webhook(process.env.TWILIO_AUTH_TOKEN, { validate: false }), (req, res) => res.send('<Response/>'));
app.post('/i-shorthand', twilio.webhook({ validate }), (req, res) => res.send('<Response/>'));
app.listen(3000);
