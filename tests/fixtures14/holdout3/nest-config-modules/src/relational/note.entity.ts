import { Entity, PrimaryGeneratedColumn, Column } from 'typeorm';
@Entity({ name: 'note' })
export class NoteEntity {
  @PrimaryGeneratedColumn() id: number;
  @Column() text: string;
}
