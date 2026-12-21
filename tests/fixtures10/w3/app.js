const express = require('express')
const crypto = require('crypto')
const app = express()
app.use(express.json())
const users = {}
app.post('/login', (req, res) => {
  const user = users[req.body.name]
  const hash = crypto.createHmac('sha256', user.salt).update(req.body.password).digest()
  if (!crypto.timingSafeEqual(hash, user.hash)) {
    return res.status(401).end()
  }
  res.json({ ok: true })
})
app.listen(3000)
