import { Controller, Get, Param, Post, Response, UploadedFile, UseInterceptors } from '@nestjs/common';
import { FileInterceptor } from '@nestjs/platform-express';
@Controller('files')
export class FilesController {
  @Post('upload')
  @UseInterceptors(FileInterceptor('file'))
  upload(@UploadedFile() file: Express.Multer.File) { return { size: file.size }; }

  @Get(':path')
  download(@Param('path') path: string, @Response() response) {
    return response.sendFile(path, { root: './public' });
  }
}
