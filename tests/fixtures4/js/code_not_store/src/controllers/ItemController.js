const pool = require('../db');
class ItemController {
  async create(req, res) {
    await pool.query('INSERT INTO items(sku) VALUES($1)', [req.body.sku]);
    res.sendStatus(201);
  }
}
module.exports = ItemController;
