import { Injectable, ExecutionContext } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
@Injectable()
export class RouteAccess {
  constructor(private r: Reflector) {}
  skip(ctx: ExecutionContext) { return this.r.get<boolean>('isPublic', ctx.getHandler()); }
}
