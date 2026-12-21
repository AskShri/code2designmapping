import { Injectable, Module } from '@nestjs/common';
import { InjectRepository, TypeOrmModule } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import { NoteEntity } from './note.entity';
import { NoteRepository } from '../note.repository';
@Injectable()
export class NoteRelationalRepository implements NoteRepository {
  constructor(@InjectRepository(NoteEntity) private readonly repo: Repository<NoteEntity>) {}
  findAll() { return this.repo.find(); }
}
@Module({
  imports: [TypeOrmModule.forFeature([NoteEntity])],
  providers: [{ provide: NoteRepository, useClass: NoteRelationalRepository }],
  exports: [NoteRepository],
})
export class RelationalNotesModule {}
