const Router = require("@koa/router");
const auth = require("../auth");
const router = new Router();
router.get("/users", async (ctx) => { ctx.body = []; });
router.del("/users/:id", auth, async (ctx) => { ctx.status = 204; });
module.exports = router;
