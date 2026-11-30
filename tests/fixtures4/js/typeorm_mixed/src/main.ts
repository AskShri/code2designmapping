import { NestFactory } from '@nestjs/core';
import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';
import { AppController } from './app.controller';
import { TagEntity, Comment, ArticleEntity } from './entities';

@Module({
  imports: [TypeOrmModule.forRoot({ type: 'postgres', entities: [TagEntity, Comment, ArticleEntity] }), TypeOrmModule.forFeature([TagEntity, Comment, ArticleEntity])],
  controllers: [AppController],
})
export class AppModule {}

async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  await app.listen(3000);
}
bootstrap();
