const { getOrder } = require('./service');

async function lookup(id) {
  return getOrder(id);
}

module.exports = { lookup };
