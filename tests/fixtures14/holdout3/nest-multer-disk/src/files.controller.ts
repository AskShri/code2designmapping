import { Controller, Get, Param, Post, Response, UploadedFile, UseInterceptors } from '@nestjs/common';
import { FileInterceptor } from '@nestjs/platform-express';
// expected: store filesystem:files, written by POST /files/upload (multer diskStorage), read by GET /files/:path
@Controller('files')
export class FilesController {
  @Post('upload')
  @UseInterceptors(FileInterceptor('file'))
  upload(@UploadedFile() file: Express.Multer.File) { return { path: file.path }; }

  @Get(':path')
  download(@Param('path') path: string, @Response() response) {
    return response.sendFile(path, { root: './files' });
  }
}
