import { Module, Controller, Get, Post } from '@nestjs/common';
import { ConfigModule } from '@nestjs/config';
import httpConfig from './http.config';
@Controller('health')
export class HealthController { @Get() ok() { return 1; } @Post() p() { return 1; } }
@Controller('cats')
export class CatsController { @Get(':id') one() { return 1; } @Get() all() { return 1; } }
@Controller('dogs')
export class DogsController { @Get() all() { return 1; } }
@Module({ imports: [ConfigModule.forRoot({ load: [httpConfig] })], controllers: [HealthController, CatsController, DogsController] })
export class AppModule {}
