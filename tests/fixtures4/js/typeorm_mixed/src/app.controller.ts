import { Controller, Get } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import { TagEntity, Comment, ArticleEntity } from './entities';

@Controller('api')
export class AppController {
  constructor(
    @InjectRepository(TagEntity) private readonly tags: Repository<TagEntity>,
    @InjectRepository(Comment) private readonly comments: Repository<Comment>,
    @InjectRepository(ArticleEntity) private readonly articles: Repository<ArticleEntity>,
  ) {}

  @Get('tags')
  listTags() { return this.tags.find(); }

  @Get('comments')
  listComments() { return this.comments.find(); }

  @Get('articles')
  listArticles() { return this.articles.find(); }
}
