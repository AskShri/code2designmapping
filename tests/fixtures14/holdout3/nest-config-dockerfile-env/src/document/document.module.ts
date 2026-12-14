import { Injectable, Module } from '@nestjs/common';
import { InjectModel, MongooseModule, Prop, Schema, SchemaFactory } from '@nestjs/mongoose';
import { Model } from 'mongoose';
import { NoteRepository } from '../note.repository';
@Schema()
export class NoteSchemaClass { @Prop() text: string; }
export const NoteSchema = SchemaFactory.createForClass(NoteSchemaClass);
@Injectable()
export class NoteDocumentRepository implements NoteRepository {
  constructor(@InjectModel(NoteSchemaClass.name) private readonly model: Model<NoteSchemaClass>) {}
  findAll() { return this.model.find(); }
}
@Module({
  imports: [MongooseModule.forFeature([{ name: NoteSchemaClass.name, schema: NoteSchema }])],
  providers: [{ provide: NoteRepository, useClass: NoteDocumentRepository }],
  exports: [NoteRepository],
})
export class DocumentNotesModule {}
