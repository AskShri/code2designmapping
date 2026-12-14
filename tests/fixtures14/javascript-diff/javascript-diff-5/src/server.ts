import Koa from "koa";
import jwt from "koa-jwt";
import { router } from "./routes";

const app = new Koa();
app.use(jwt({ secret: process.env.JWT_SECRET }).unless({ path: [/^\/swagger-/] }));
app.use(router.routes()).use(router.allowedMethods());
app.listen(3000);
