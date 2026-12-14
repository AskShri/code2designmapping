import Router from "@koa/router";
import { wrapper } from "koa-swagger-decorator";
import UserController from "./controller/user";

// koa-swagger-decorator README (v1): wrap a koa router, then call router.swagger()
const router = new Router();
wrapper(router);

router.get("/users", UserController.getUsers);

// registers GET /swagger-json and GET /swagger-html (library defaults, dist/wrapper.js handleSwagger)
router.swagger({ title: "API", description: "API", version: "1.0.0" });

export { router };
