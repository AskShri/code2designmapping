import { Injectable, CanActivate, ExecutionContext } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
export const ROLES_KEY = 'roles';
@Injectable()
export class RolesGuard implements CanActivate {
  constructor(private reflector: Reflector) {}
  canActivate(ctx: ExecutionContext) {
    const roles = this.reflector.get<string[]>(ROLES_KEY, ctx.getHandler());
    if (!roles) return true;
    return roles.includes(ctx.switchToHttp().getRequest().user.role);
  }
}
