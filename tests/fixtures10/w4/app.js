const express = require('express')
const crypto = require('crypto')
const app = express()
app.use(express.json())
const { shopifyApi } = require('@shopify/shopify-api')
const shopify = shopifyApi({})
app.post('/shopify', async (req, res) => {
  const { valid, topic } = await shopify.webhooks.validate({ rawBody: req.body, rawRequest: req, rawResponse: res })
  if (!valid) {
    return res.sendStatus(401)
  }
  res.sendStatus(200)
})
app.listen(3000)
