const Router = require("@koa/router");
const router = new Router({ prefix: "/items" });
router.get("/", async (ctx) => { ctx.body = []; });
router.delete("/:id", async (ctx) => { ctx.status = 204; });
module.exports = router;
