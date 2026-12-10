const { Order } = require("../models");
exports.list = async (req, res) => {
  res.send(await Order.findAll());
};
