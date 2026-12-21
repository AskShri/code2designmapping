import { Controller, Get, Param } from '@nestjs/common';
import { GetObjectCommand, S3Client } from '@aws-sdk/client-s3';
import fileConfig, { FileDriver } from './file.config';
@Controller('files')
export class FilesController {
  @Get(':key')
  async url(@Param('key') key: string) {
    if (fileConfig().driver === FileDriver.LOCAL) {
      return '/files/' + key;
    } else {
      const s3 = new S3Client({});
      return s3.send(new GetObjectCommand({ Bucket: 'b', Key: key }));
    }
  }
}
