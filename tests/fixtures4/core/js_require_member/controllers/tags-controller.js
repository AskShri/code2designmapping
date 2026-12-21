const db = require("../lib/db");
exports.list = async (req, res) => {
  const r = await db.query("SELECT name FROM tags");
  res.json(r.rows);
};
