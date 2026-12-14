import { NestFactory } from '@nestjs/core';
import { AppModule } from './app';
NestFactory.create(AppModule).then(a => a.listen(3000));
