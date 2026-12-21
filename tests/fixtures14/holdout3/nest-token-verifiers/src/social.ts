import { Body, Controller, Post } from '@nestjs/common';
import { GoogleVerifier } from './google';
import { AppleVerifier } from './apple';
@Controller('auth')
export class SocialController {
  constructor(private readonly google: GoogleVerifier, private readonly apple: AppleVerifier) {}
  @Post('google/login')
  googleLogin(@Body() b: { idToken: string }) { return this.google.verify(b.idToken); }
  @Post('apple/login')
  appleLogin(@Body() b: { idToken: string }) { return this.apple.verify(b.idToken); }
}
