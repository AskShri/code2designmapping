const Router = require('@koa/router');
const knex = require('knex')({ client: 'pg', connection: process.env.DATABASE_URL });
const router = new Router();
router.get('/', async (ctx) => { ctx.body = await knex('users').select('*'); });
router.post('/:id/roles', async (ctx) => { await knex('user_roles').insert({ user_id: ctx.params.id, role: ctx.request.body.role }); ctx.status = 201; });
module.exports = router;
