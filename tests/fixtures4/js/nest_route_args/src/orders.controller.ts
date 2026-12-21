import { Controller, Delete, Get, Post, UseGuards } from '@nestjs/common';
import { JwtAuthGuard } from './jwt.guard';
import { ORDERS, EXPORT_PATH } from './paths';
import { buildPath } from './dynamic';

const ORDER_ID = ':orderId';

@Controller(ORDERS)
export class OrdersController {
  @Get(ORDER_ID)
  one() { return 1; }

  @Get(EXPORT_PATH)
  @UseGuards(JwtAuthGuard)
  exportAll() { return []; }

  @Post(['bulk', 'batch'])
  bulk() { return []; }

  @Delete(buildPath('purge'))
  @UseGuards(JwtAuthGuard)
  purge() { return 0; }
}
