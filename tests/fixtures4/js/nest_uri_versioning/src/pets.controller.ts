import { Controller, Get, Version, VERSION_NEUTRAL } from '@nestjs/common';

@Controller({ path: 'cats', version: '2' })
export class CatsController {
  @Get()
  findAll() { return []; }
}

@Controller('dogs')
export class DogsController {
  @Version('3')
  @Get()
  findAll() { return []; }

  @Get('breeds')
  breeds() { return []; }
}

@Controller({ path: 'birds', version: ['1', '2'] })
export class BirdsController {
  @Get()
  findAll() { return []; }
}

@Controller({ version: '4' })
export class StatusController {
  @Get('status')
  status() { return 'ok'; }
}

@Controller({ path: 'health', version: VERSION_NEUTRAL })
export class HealthController {
  @Get()
  check() { return 'ok'; }
}
