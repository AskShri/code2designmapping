import * as swagger from "koa-swagger-decorator";
import UserController from "./controller/user";

const apiRouter = new swagger.SwaggerRouter({ prefix: "/api" });

apiRouter.get("/users", UserController.getUsers);
apiRouter.del("/users/:id", UserController.getUsers);

apiRouter.swagger({ title: "API", version: "1.0.0", swaggerJsonEndpoint: "/docs.json", swaggerHtmlEndpoint: "/docs" });

export default apiRouter;
