import { Module } from '@nestjs/common';
import { ProfileController, ProfileService } from './profile';
@Module({ controllers: [ProfileController], providers: [ProfileService] })
export class AppModule {}
