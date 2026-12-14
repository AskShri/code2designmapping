const Koa = require('koa');
const jwt = require('koa-jwt');
const Router = require('@koa/router');

const app = new Koa();
const router = new Router();
router.get('/invoices/:id', async (ctx) => { ctx.body = { id: ctx.params.id }; });      // exempt: /^\/invoices\/\d+$/
router.get('/files/:name', async (ctx) => { ctx.body = {}; });                          // exempt: /^\/files\/[\w-]+\.pdf$/
router.get('/reports/:year', async (ctx) => { ctx.body = {}; });                        // NOT exempt: the string is compared with the URL
router.get('/accounts', async (ctx) => { ctx.body = []; });                             // protected

app.use(jwt({ secret: process.env.JWT_SECRET }).unless({ path: [/^\/invoices\/\d+$/, /^\/files\/[\w-]+\.pdf$/, '/reports/:year'] }));
app.use(router.routes());
app.listen(3000);
