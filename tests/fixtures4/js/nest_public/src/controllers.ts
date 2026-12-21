import { Body, Controller, Get, Post, SetMetadata, UseGuards } from '@nestjs/common';
import { ApiResponse } from '@nestjs/swagger';
import { ApiPublic, IS_PUBLIC_KEY, OpenRoute, Public } from './auth/public.decorator';
import { ApiKeyGuard } from './auth/guards';

@Controller('auth')
export class AuthController {
  // baseline that already works at v0.5.2: method-level @Public() next to the route decorator
  @Public()
  @Post('login')
  login(@Body() body: any) { return body; }

  // baseline: no marker, stays behind the global guard
  @Get('profile')
  profile() { return {}; }

  // H: composite decorator (applyDecorators(Public(), ...)) with a multi-line argument
  @ApiPublic({
    summary: 'register',
  })
  @Post('register')
  register(@Body() body: any) { return body; }

  // I: @Public() separated from the route decorator by a multi-line decorator
  @Public()
  @ApiResponse({
    status: 200,
  })
  @Post('refresh')
  refresh(@Body() body: any) { return body; }

  // J: multi-line decorator between the route decorator and the method
  @Public()
  @Post('reset')
  @ApiResponse({
    status: 200,
  })
  reset(@Body() body: any) { return body; }
}

// A: class-level @Public() above @Controller
@Public()
@Controller('catalog')
export class CatalogController {
  @Get()
  list() { return []; }
}

// B: class-level @Public() below @Controller
@Controller('pages')
@Public()
export class PagesController {
  @Get()
  list() { return []; }
}

@Controller('orders')
export class OrdersController {
  // C: inline SetMetadata with the key constant
  @SetMetadata(IS_PUBLIC_KEY, true)
  @Get('track')
  track() { return {}; }

  // D: inline SetMetadata with the key literal
  @SetMetadata('isPublic', true)
  @Get('quote')
  quote() { return {}; }

  // E: project-specific decorator that sets the same key
  @OpenRoute()
  @Get('prices')
  prices() { return []; }

  // baseline: no marker
  @Post()
  create(@Body() body: any) { return body; }
}

@Controller('webhooks')
export class WebhooksController {
  // F: public for the global guard, still protected by a route-level guard that ignores the marker
  @Public()
  @UseGuards(ApiKeyGuard)
  @Post('stripe')
  stripe(@Body() payload: any) { return payload; }
}

// G: public for the global guard, still protected by a controller-level guard that ignores the marker
@UseGuards(ApiKeyGuard)
@Controller('partners')
export class PartnersController {
  @Public()
  @Get('feed')
  feed() { return []; }
}
