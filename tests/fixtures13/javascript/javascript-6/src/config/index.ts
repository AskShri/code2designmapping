import dotenv from 'dotenv';
dotenv.config();
export default {
  port: parseInt(process.env.PORT || '3000', 10),
  databaseURL: process.env.MONGODB_URI,
  jwtSecret: process.env.JWT_SECRET,
  api: {
    prefix: '/api',
  },
};
