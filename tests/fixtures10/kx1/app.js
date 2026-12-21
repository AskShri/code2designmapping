const express = require('express')
const db = require('./db')
const app = express()
app.delete('/articles/:id', async (req, res) => {
  const q = db('articles').where({ id: req.params.id })
  await q.del()
  res.json({})
})
app.put('/articles/:id', async (req, res) => {
  const q = db('articles').where({ id: req.params.id })
  await q.update({ title: 'x' })
  res.json({})
})
app.listen(3000)
