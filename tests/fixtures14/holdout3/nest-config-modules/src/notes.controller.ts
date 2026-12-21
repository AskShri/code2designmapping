import { Controller, Get } from '@nestjs/common';
import { NoteRepository } from './note.repository';
@Controller('notes')
export class NotesController {
  constructor(private readonly notes: NoteRepository) {}
  @Get()
  list() { return this.notes.findAll(); }
}
