const express = require('express');
const twilio = require('twilio');
const { twilioOptions } = require('./opts');

const config = { twilio: { validate: false } };
const app = express();
const hooks = express.Router();

hooks.use(
  twilio.webhook(
    process.env.TWILIO_AUTH_TOKEN,
    {
      validate: false
    }
  )
);
hooks.post('/inbound', (req, res) => res.send('ok'));
app.use('/hooks', hooks);

app.post('/imported', twilio.webhook(twilioOptions), (req, res) => res.send('ok'));
app.post('/member', twilio.webhook(config.twilio), (req, res) => res.send('ok'));
app.post('/strict', twilio.webhook({
  validate: true,
  url: 'https://example.org/strict',
}), (req, res) => res.send('ok'));
app.post('/bare', twilio.webhook(), (req, res) => res.send('ok'));
const tok = process.env.TWILIO_AUTH_TOKEN;
app.post('/tok', twilio.webhook(tok), (req, res) => res.send('ok'));
app.listen(3000);
