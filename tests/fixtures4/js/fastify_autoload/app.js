const path = require('node:path');
const fastify = require('fastify')();
const autoload = require('@fastify/autoload');
fastify.register(autoload, { dir: path.join(__dirname, 'routes'), autoHooks: true, cascadeHooks: true, options: { prefix: '/api' } });
fastify.listen({ port: 3000 });
