const Router = require("@koa/router");
const users = require("./users");
const items = require("./items");
const router = new Router();
router.use("/api", users.routes());
router.use("/api", items.routes());
module.exports = router;
