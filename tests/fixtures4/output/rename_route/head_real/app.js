const express = require('express');
const helmet = require('helmet');
const User = require('./user.model');
const auth = require('./auth');

const app = express();
app.use(helmet());

app.get('/health', auth(), (req, res) => res.send('ok'));

app.post('/send-verification-email', auth(), async (req, res) => {
  const user = await User.findOne({ email: req.body.email });
  res.send(user);
});

app.listen(3000);
