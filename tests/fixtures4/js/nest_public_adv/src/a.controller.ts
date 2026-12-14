import { Controller, Get, SetMetadata } from '@nestjs/common';
export const Public = () => SetMetadata('isPublic', true);
@Controller('a')
export class AController {
  @Public()
  @Get('open')
  open() { return 1; }
  @Get('closed')
  closed() { return 2; }
}
