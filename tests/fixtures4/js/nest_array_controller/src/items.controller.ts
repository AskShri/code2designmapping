import { Controller, Get, Post, UseGuards } from '@nestjs/common';
import { JwtAuthGuard } from './jwt.guard';

@Controller(['items', 'products'])
export class ItemsController {
  @Get()
  list() { return []; }

  @Post(':id/buy')
  @UseGuards(JwtAuthGuard)
  buy() { return 1; }
}
