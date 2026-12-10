import { SwaggerRouter } from "koa-swagger-decorator";
import UserController from "./controller/user";

// koa-swagger-decorator README: const router = new SwaggerRouter();
const router = new SwaggerRouter();

router.get("/users", UserController.getUsers);

export { router };
