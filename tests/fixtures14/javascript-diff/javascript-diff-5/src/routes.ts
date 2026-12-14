import { SwaggerRouter } from "koa-swagger-decorator";
import UserController from "./controller/user";

const router = new SwaggerRouter();
router.swagger({ title: "API", description: "API", version: "1.0.0" });
router.map(UserController, { doValidation: false });

export { router };
