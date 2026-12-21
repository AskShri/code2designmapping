const Koa = require('koa');
const jwt = require('koa-jwt');
const swagger = require('koa-swagger-decorator');
const Router = require('@koa/router');

const app = new Koa();
const unprotectedRouter = new Router();
unprotectedRouter.get('/', async (ctx) => { ctx.body = 'hello'; });

const protectedRouter = new swagger.SwaggerRouter();
protectedRouter.get('/users', async (ctx) => { ctx.body = []; });
if (process.env.NODE_ENV !== 'production') {
  protectedRouter.swagger({ title: 'api', version: '1.0.0' });
}

app.use(unprotectedRouter.routes()).use(unprotectedRouter.allowedMethods());
app.use(jwt({ secret: process.env.JWT_SECRET }).unless({ path: [/^\/swagger-/] }));
app.use(protectedRouter.routes()).use(protectedRouter.allowedMethods());
app.listen(3000);
