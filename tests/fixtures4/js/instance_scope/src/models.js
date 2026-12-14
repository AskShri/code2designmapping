const mongoose = require('mongoose');
const User = mongoose.model('User', new mongoose.Schema({ email: String }));
const Order = mongoose.model('Order', new mongoose.Schema({ total: Number }));
module.exports = { User, Order };
