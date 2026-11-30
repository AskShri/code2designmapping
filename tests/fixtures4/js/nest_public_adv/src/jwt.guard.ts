import { Injectable } from '@nestjs/common';
import { AuthGuard } from '@nestjs/passport';
// passport guard that never reads the public marker
@Injectable()
export class JwtGuard extends AuthGuard('jwt') {}
