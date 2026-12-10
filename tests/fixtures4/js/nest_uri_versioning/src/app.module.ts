import { Module } from '@nestjs/common';
import { CatsController, DogsController, BirdsController, StatusController, HealthController } from './pets.controller';
@Module({ controllers: [CatsController, DogsController, BirdsController, StatusController, HealthController] })
export class AppModule {}
