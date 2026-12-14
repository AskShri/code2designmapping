import { Injectable, ExecutionContext } from '@nestjs/common';
import { AuthGuard } from '@nestjs/passport';
import { RouteAccess } from './route-access.service';
@Injectable()
export class JwtGuard extends AuthGuard('jwt') {
  constructor(private access: RouteAccess) { super(); }
  canActivate(ctx: ExecutionContext) {
    if (this.access.skip(ctx)) return true;
    return super.canActivate(ctx);
  }
}
