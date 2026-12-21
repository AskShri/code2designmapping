const passport = require('passport');
const { Strategy: GitHubStrategy } = require('passport-github2');
const OAuth2Strategy = require('passport-oauth2');
const User = require('../models/User');

passport.use(
  new GitHubStrategy({ clientID: process.env.GITHUB_ID, clientSecret: process.env.GITHUB_SECRET, callbackURL: '/auth/github/callback' },
    async (accessToken, refreshToken, profile, done) => {
      let user = await User.findOne({ github: profile.id });
      if (!user) {
        user = new User({ github: profile.id });
        await user.save();
      }
      return done(null, user);
    }),
);

const linkedinStrategy = new OAuth2Strategy(
  { authorizationURL: 'https://www.linkedin.com/oauth/v2/authorization', tokenURL: 'https://www.linkedin.com/oauth/v2/accessToken', clientID: process.env.LINKEDIN_ID, clientSecret: process.env.LINKEDIN_SECRET, callbackURL: '/auth/linkedin/callback' },
  async (accessToken, refreshToken, params, done) => {
    const response = await fetch('https://api.linkedin.com/v2/userinfo', { headers: { Authorization: `Bearer ${accessToken}` } });
    const profile = await response.json();
    const user = await User.findOneAndUpdate({ linkedin: profile.sub }, { email: profile.email }, { upsert: true });
    return done(null, user);
  },
);
passport.use('linkedin', linkedinStrategy);

module.exports = passport;
