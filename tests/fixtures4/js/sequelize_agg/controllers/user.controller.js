const db = require("../models");
const User = db.user;
exports.signup = async (req, res) => {
  const user = await User.create({ username: req.body.username, password: req.body.password });
  res.send(user);
};
