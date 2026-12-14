import { request, prefix } from 'koa-swagger-decorator';
@prefix('/users')
export default class UserController {
  @request('get', '')
  static async list(ctx) { ctx.body = []; }
  @request('delete', '/{id}')
  static async del(ctx) { ctx.body = {}; }
}
