import Koa from "koa";
import jwt from "koa-jwt";
import { createConnection } from "typeorm";
import { router } from "./routes";

createConnection({ type: "postgres", url: process.env.DATABASE_URL, entities: [__dirname + "/entity/*.ts"] }).then(() => {
    const app = new Koa();
    app.use(jwt({ secret: "s" }).unless({ path: ["/user", /^\/public\//] }));
    app.use(router.routes()).use(router.allowedMethods());
    app.listen(3000);
});
