import Router from "@koa/router";
import { wrapper } from "koa-swagger-decorator";
import UserController from "./controller/user";

// only `docs` is wrapped; `router.swagger` here is a project method added below, not the library's
const router = new Router();
const docs = new Router();
wrapper(docs);
(router as any).swagger = (_o: unknown) => undefined;

router.get("/users", UserController.getUsers);
router.swagger({ title: "API", description: "API", version: "1.0.0" });

export { router };
