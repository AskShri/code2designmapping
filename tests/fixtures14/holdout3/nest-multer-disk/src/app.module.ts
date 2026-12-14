import { Module } from '@nestjs/common';
import { MulterModule } from '@nestjs/platform-express';
import { diskStorage } from 'multer';
import { FilesController } from './files.controller';
@Module({
  imports: [MulterModule.register({ storage: diskStorage({ destination: './files' }) })],
  controllers: [FilesController],
})
export class AppModule {}
