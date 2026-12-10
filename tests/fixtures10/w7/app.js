const express = require('express')
const crypto = require('crypto')
const app = express()
app.use(express.json())
function a() {}
function b() {}
app.post('/hook', (req, res) => {
  const sig = Buffer.from(req.headers['x-signature'] || '')
  const exp = Buffer.from(crypto.createHmac('sha256', process.env.SECRET).update(req.rawBody).digest('hex'))
  if (crypto.timingSafeEqual(sig, exp)) {
    req.verified = true
  }
  if (req.body.type === 'a') {
    a()
  } else {
    b()
  }
  return res.end()
})
app.listen(3000)
