const StockService = require('../services/StockService');
class StockController {
  constructor() { this.svc = new StockService(); }
  async list(req, res) { res.json(await this.svc.find()); }
}
module.exports = new StockController();
