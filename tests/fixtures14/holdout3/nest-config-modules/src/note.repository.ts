export abstract class NoteRepository {
  abstract findAll(): Promise<unknown[]>;
}
