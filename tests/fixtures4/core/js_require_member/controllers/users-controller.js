const db = require("../lib/db");
module.exports = {
  async list(req, res) {
    const r = await db.query("SELECT id, email FROM users");
    res.json(r.rows);
  },
};
