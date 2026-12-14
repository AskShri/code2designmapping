import { registerAs } from '@nestjs/config';
export default registerAs('http', () => {
  return { prefix: process.env.HTTP_PREFIX ?? 'v-api' };
});
