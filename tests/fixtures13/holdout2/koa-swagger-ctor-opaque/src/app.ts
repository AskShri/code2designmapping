import Koa from 'koa';
import { SwaggerRouter } from 'koa-swagger-decorator';
import { docsOptions } from './docs';
const app = new Koa();
const router = new SwaggerRouter({}, docsOptions);
router.get('/ping', async (ctx) => { ctx.body = 'ok'; });
router.swagger({ title: 'x', swaggerJsonEndpoint: '/spec.json' });
app.use(router.routes());
app.listen(3000);
