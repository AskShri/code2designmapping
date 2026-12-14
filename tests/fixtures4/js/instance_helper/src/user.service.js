const User = require('./user.model');

const createUser = async (body) => {
  return User.create(body);
};

const getUserById = async (id) => {
  return User.findById(id);
};

const updateUserById = async (id, body) => {
  const user = await getUserById(id);
  Object.assign(user, body);
  await user.save();
  return user;
};

module.exports = { createUser, getUserById, updateUserById };
