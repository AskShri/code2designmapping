import { SwaggerRouter } from "./docs";
import UserController from "./controller/user";

const protectedRouter = new SwaggerRouter();

protectedRouter.get("/users", UserController.getUsers);

export { protectedRouter };
