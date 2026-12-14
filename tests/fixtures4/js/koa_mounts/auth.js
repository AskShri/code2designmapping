module.exports = async function auth(ctx, next) {
  ctx.assert(ctx.state.user, 401);
  return next();
};
