const express = require('express')
const crypto = require('crypto')
const app = express()
app.use(express.json())
const twilio = require('twilio')
const url = 'https://x/twilio'
function handle(b) {}
app.post('/twilio', (req, res) => {
  if (twilio.validateRequest(process.env.TOKEN, req.headers['x-twilio-signature'], url, req.body)) {
    console.log('valid')
  } else {
    console.log('invalid signature')
  }
  handle(req.body)
  return res.send('<Response/>')
})
app.listen(3000)
