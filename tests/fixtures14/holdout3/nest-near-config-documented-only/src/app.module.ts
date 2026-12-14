import { Module } from '@nestjs/common';
import { isRelationalDatabase, fileDriver } from './db.config';
import { DocumentNotesModule } from './document/document.module';
import { RelationalNotesModule } from './relational/relational.module';
import { S3UploadModule } from './s3/s3.module';
import { NotesController } from './notes.controller';
// no descriptor puts the documented env file in place: the `?? ""` fallback does not decide the choice
const persistence = isRelationalDatabase ? RelationalNotesModule : DocumentNotesModule;
const uploader = fileDriver === 's3' ? [S3UploadModule] : [];
@Module({ imports: [persistence, ...uploader], controllers: [NotesController] })
export class AppModule {}
