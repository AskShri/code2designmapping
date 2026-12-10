module.exports = (sequelize, Sequelize) => {
  const Order = sequelize.define("orders", { total: { type: Sequelize.DECIMAL } });
  return Order;
};
