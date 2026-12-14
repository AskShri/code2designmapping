import { Controller, Get } from '@nestjs/common';
@Controller({ path: 'items', version: '1' })
export class ItemsController {
  @Get()
  list() { return []; }
}
