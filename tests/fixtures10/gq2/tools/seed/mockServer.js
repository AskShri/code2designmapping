const db = require('../../db')
function wipe() { return db('secrets').del() }
const resolvers = { Query: { ping: () => 'pong' } }
module.exports = { resolvers, wipe }
