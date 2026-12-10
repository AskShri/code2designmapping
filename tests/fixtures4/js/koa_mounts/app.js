const Koa = require("koa");
const helmet = require("koa-helmet");
const routes = require("./routes");
const app = new Koa();
app.use(helmet());
app.use(routes.routes());
app.use(routes.allowedMethods());
app.listen(3000);
