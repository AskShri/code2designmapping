import { Controller, Post, Get, Module, UploadedFile, UseInterceptors } from '@nestjs/common';
import { MulterModule } from '@nestjs/platform-express';
import { FileInterceptor } from '@nestjs/platform-express';
import { memoryStorage } from 'multer';
import { storageFor } from './storage';
@Controller('docs')
export class DocsController {
  @Post('disk')
  @UseInterceptors(FileInterceptor('file'))
  disk(@UploadedFile() file: Express.Multer.File) { return file.path; }
  @Post('mem')
  @UseInterceptors(FileInterceptor('file', { storage: memoryStorage() }))
  mem(@UploadedFile() file: Express.Multer.File) { return file.buffer.length; }
  @Post('limited')
  @UseInterceptors(FileInterceptor('file', { limits: { fileSize: 1000 } }))
  limited(@UploadedFile() file: Express.Multer.File) { return file.path; }
  @Post('custom')
  @UseInterceptors(FileInterceptor('file', { storage: storageFor('docs') }))
  custom(@UploadedFile() file: Express.Multer.File) { return file.path; }
  @Get('plain')
  plain() { return 1; }
}
@Module({ imports: [MulterModule.register({ dest: './upload' })], controllers: [DocsController] })
export class AppModule {}
