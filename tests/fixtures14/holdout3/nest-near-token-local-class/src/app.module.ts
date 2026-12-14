import { Module } from '@nestjs/common';
import { SocialController, GoogleVerifier } from './social';
@Module({ controllers: [SocialController], providers: [GoogleVerifier] })
export class AppModule {}
