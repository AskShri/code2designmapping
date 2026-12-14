import { Module } from '@nestjs/common';
import { SocialController } from './social';
import { GoogleVerifier } from './google';
import { AppleVerifier } from './apple';
@Module({ controllers: [SocialController], providers: [GoogleVerifier, AppleVerifier] })
export class AppModule {}
