const mongoose = require('mongoose');

const userSchema = new mongoose.Schema({ email: String, github: String, linkedin: String });

const User = mongoose.model('User', userSchema);
module.exports = User;
