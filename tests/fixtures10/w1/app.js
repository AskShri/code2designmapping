const express = require('express')
const crypto = require('crypto')
const app = express()
app.use(express.json())
const client = require('twilio')(process.env.SID, process.env.TOKEN)
function validateRequest(b) { return b && typeof b.to === 'string' }
app.post('/sms', (req, res) => {
  if (!validateRequest(req.body)) {
    return res.status(400).json({ error: 'bad body' })
  }
  client.messages.create({ to: req.body.to, body: req.body.text })
  res.json({})
})
app.listen(3000)
