import { Module } from '@nestjs/common';
import { isDocumentDatabase, fileDriver } from './db.config';
import { DocumentNotesModule } from './document/document.module';
import { RelationalNotesModule } from './relational/relational.module';
import { S3UploadModule } from './s3/s3.module';
import { NotesController } from './notes.controller';
// expected with the checked-in defaults: only postgres:note; no mongodb store, no S3
const persistence = isDocumentDatabase ? DocumentNotesModule : RelationalNotesModule;
const uploader = fileDriver === 's3' ? [S3UploadModule] : [];
@Module({ imports: [persistence, ...uploader], controllers: [NotesController] })
export class AppModule {}
