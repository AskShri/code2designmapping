import { Module } from '@nestjs/common';
import { APP_GUARD } from '@nestjs/core';
import { JwtAuthGuard } from './auth/guards';
import { AuthController, CatalogController, PagesController, OrdersController, WebhooksController, PartnersController } from './controllers';

@Module({
  controllers: [AuthController, CatalogController, PagesController, OrdersController, WebhooksController, PartnersController],
  providers: [{ provide: APP_GUARD, useClass: JwtAuthGuard }],
})
export class AppModule {}
