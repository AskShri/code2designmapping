import { Context } from "koa";
import { getManager } from "typeorm";
import { User } from "../entity/user";

export default class UserController {
    public static async getUsers(ctx: Context): Promise<void> {
        ctx.body = await getManager().getRepository(User).find();
    }
}
