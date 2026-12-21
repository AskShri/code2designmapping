const Sequelize = require("sequelize");
const sequelize = new Sequelize("testdb", "root", process.env.DB_PASSWORD, { host: "localhost", dialect: "mysql" });
const db = {};
db.Sequelize = Sequelize;
db.sequelize = sequelize;
db.user = require("./user.model.js")(sequelize, Sequelize);
db.Order = require("./order.model.js")(sequelize, Sequelize);
module.exports = db;
