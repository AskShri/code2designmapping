const { Pool } = require('pg');
const pool = new Pool();

module.exports = async function (instance, opts) {
  instance.register(require('./sub/orders'), { prefix: '/orders' });
  instance.get('/', { handler: async () => (await pool.query('SELECT id FROM items')).rows });
  instance.route({
    method: ['PUT', 'PATCH'],
    url: '/:id',
    preHandler: [instance.authenticate],
    handler: async (req) => {
      await pool.query('UPDATE items SET name = $1 WHERE id = $2', [req.body.name, req.params.id]);
    },
  });
};
