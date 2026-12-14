import { Module } from '@nestjs/common';
import { ConfigModule } from '@nestjs/config';
import appConfig from './app.config';
import { ItemsController } from './items.controller';
import { HomeController } from './home.controller';
@Module({ imports: [ConfigModule.forRoot({ isGlobal: true, load: [appConfig] })], controllers: [ItemsController, HomeController] })
export class AppModule {}
