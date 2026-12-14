import { registerAs } from '@nestjs/config';
export enum FileDriver { LOCAL = 'local', S3 = 's3' }
export default registerAs('file', () => ({
  driver: (process.env.FILE_DRIVER as FileDriver | undefined) ?? FileDriver.LOCAL,
}));
