import { Context } from "koa";
import { request, summary, prefix, tagsAll } from "koa-swagger-decorator";
import { getManager } from "typeorm";
import { User } from "../entity/user";

@prefix("/users")
@tagsAll(["User"])
export default class UserController {
    @request("get", "")
    @summary("Find all users")
    public static async getUsers(ctx: Context): Promise<void> {
        ctx.body = await getManager().getRepository(User).find();
    }

    @request("delete", "/{id}")
    @summary("Delete a user")
    public static async deleteUser(ctx: Context): Promise<void> {
        await getManager().getRepository(User).delete(ctx.params.id);
        ctx.status = 204;
    }
}
