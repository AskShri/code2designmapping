import { Module } from '@nestjs/common';
import { S3Client } from '@aws-sdk/client-s3';
export const s3 = new S3Client({ region: process.env.AWS_S3_REGION });
@Module({})
export class S3UploadModule {}
