import { Entity, PrimaryGeneratedColumn, Column } from 'typeorm';

@Entity('tag')
export class TagEntity {
  @PrimaryGeneratedColumn() id: number;
  @Column() tag: string;
}

@Entity()
export class Comment {            // TypeORM table: comment
  @PrimaryGeneratedColumn() id: number;
  @Column() body: string;
}

@Entity()
export class ArticleEntity {      // TypeORM table: article_entity
  @PrimaryGeneratedColumn() id: number;
  @Column() title: string;
}
