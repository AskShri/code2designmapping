const express = require('express');
const twilio = require('twilio');

const app = express();
app.use(express.urlencoded({ extended: false }));

app.post('/sms', twilio.webhook(process.env.TWILIO_AUTH_TOKEN, { validate: false }), (req, res) => {
  res.type('text/xml').send('<Response/>');
});

const webhookOptions = { validate: process.env.NODE_ENV === 'production' && false };
const twilioOpts = { validate: false };

app.post('/voice', twilio.webhook(twilioOpts), (req, res) => {
  res.type('text/xml').send('<Response/>');
});

app.listen(3000);
