import { registerAs } from '@nestjs/config';
export default registerAs('app', () => ({
  apiPrefix: process.env.API_PREFIX || 'api',
}));
