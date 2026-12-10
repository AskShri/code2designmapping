import Koa from "koa";
import jwt from "koa-jwt";
import { createConnection } from "typeorm";
import apiRouter from "./routes";

createConnection({ type: "postgres", url: process.env.DATABASE_URL, entities: [__dirname + "/entity/*.ts"] }).then(() => {
    const app = new Koa();
    app.use(jwt({ secret: "s" }).unless({ path: ["/api/docs"], method: "OPTIONS" }));
    app.use(apiRouter.routes());
    app.listen(3000);
});
