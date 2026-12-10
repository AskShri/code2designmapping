const express = require('express')
const crypto = require('crypto')
const app = express()
app.use(express.json())
const { Webhooks } = require('@octokit/webhooks')
const webhooks = new Webhooks({ secret: process.env.GH_SECRET })
app.post('/gh', async (req, res) => {
  if (!(await webhooks.verify(req.rawBody, req.headers['x-hub-signature-256']))) {
    return res.status(401).end()
  }
  res.end()
})
app.listen(3000)
