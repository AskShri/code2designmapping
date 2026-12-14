import { Module } from '@nestjs/common';
import { MulterModule } from '@nestjs/platform-express';
import { memoryStorage } from 'multer';
import { FilesController } from './files.controller';
@Module({
  imports: [MulterModule.register({ storage: memoryStorage() })],
  controllers: [FilesController],
})
export class AppModule {}
