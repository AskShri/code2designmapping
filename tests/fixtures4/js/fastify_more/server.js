const fastify = require('fastify')();
const jwt = require('@fastify/jwt');
fastify.register(jwt, { secret: process.env.JWT_SECRET });
fastify.register(require('@fastify/rate-limit'), { max: 100 });
fastify.decorate('authenticate', async (req) => { await req.jwtVerify(); });
fastify.register(require('./routes/items'), { prefix: '/items' });
fastify.register(async function (instance) {
  instance.get('/me', async (req) => req.user);
  instance.addHook('onRequest', instance.authenticate);
}, { prefix: '/v1' });
fastify.route({ method: 'GET', url: '/version', handler: async () => ({ v: 1 }) });
fastify.get('/about', async () => 'about');
fastify.listen({ port: 3000 });
