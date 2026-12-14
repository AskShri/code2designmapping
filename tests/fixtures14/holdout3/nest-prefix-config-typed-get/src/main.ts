import { NestFactory } from '@nestjs/core';
import { VersioningType, RequestMethod } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { AppModule } from './app.module';
async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  const config = app.get<ConfigService>(ConfigService);
  app.setGlobalPrefix(config.get<string>('http.prefix'), { exclude: [{ path: 'health', method: RequestMethod.GET }, 'cats/*splat'] });
  await app.listen(3000);
}
bootstrap();
