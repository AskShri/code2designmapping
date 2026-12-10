import Koa from 'koa';
import { SwaggerRouter } from 'koa-swagger-decorator';
const app = new Koa();
const router = new SwaggerRouter({ prefix: '/api' }, { swaggerHtmlEndpoint: '/docs', swaggerJsonEndpoint: '/docs.json' });
router.get('/ping', async (ctx) => { ctx.body = 'ok'; });
router.swagger({ title: 'x' });
app.use(router.routes());
app.listen(3000);
