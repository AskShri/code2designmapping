import Koa from 'koa';
import { SwaggerRouter } from 'koa-swagger-decorator';
const app = new Koa();
const router = new SwaggerRouter({ prefix: '/api' }, { title: 'API' });
router.get('/ping', async (ctx) => { ctx.body = 'ok'; });
router.swagger({ swaggerJsonEndpoint: '/spec.json' });
app.use(router.routes());
app.listen(3000);
