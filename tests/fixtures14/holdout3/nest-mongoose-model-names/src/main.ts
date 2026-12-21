import { NestFactory } from '@nestjs/core';
import { AppModule } from './cats';
NestFactory.create(AppModule).then(a => a.listen(3000));
