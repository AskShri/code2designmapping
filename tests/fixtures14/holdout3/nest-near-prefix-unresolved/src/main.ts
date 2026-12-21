import { NestFactory } from '@nestjs/core';
import { RequestMethod } from '@nestjs/common';
import { AppModule } from './app.module';

async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  app.setGlobalPrefix(process.env.API_PREFIX, { exclude: [{ path: 'health', method: RequestMethod.POST }] });
  await app.listen(3000);
}
void bootstrap();
