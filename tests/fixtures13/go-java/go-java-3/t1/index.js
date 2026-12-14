const express = require('express');
const twilio = require('twilio');
const { MessagingResponse } = twilio.twiml;

const app = express();
app.use(express.urlencoded({ extended: false }));

const shouldValidate = process.env.NODE_ENV !== 'test';

app.post('/sms', twilio.webhook({ validate: false }), (req, res) => {
  const twiml = new MessagingResponse();
  twiml.message('Thanks!');
  res.type('text/xml').send(twiml.toString());
});

app.post('/voice', twilio.webhook({ validate: shouldValidate }), (req, res) => {
  res.type('text/xml').send('<Response/>');
});

app.post('/status', twilio.webhook(), (req, res) => {
  res.sendStatus(204);
});

app.post('/fax', twilio.webhook({
  validate: false,
}), (req, res) => {
  res.sendStatus(204);
});

app.listen(3000);
