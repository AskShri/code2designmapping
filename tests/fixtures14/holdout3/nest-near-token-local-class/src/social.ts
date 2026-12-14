import { Body, Controller, Injectable, Post } from '@nestjs/common';
import { OAuth2Client } from './oauth2-client';
@Injectable()
export class GoogleVerifier {
  private google: OAuth2Client;
  constructor() { this.google = new OAuth2Client(); }
  async verify(idToken: string) {
    const ticket = await this.google.verifyIdToken({ idToken });
    return ticket.getPayload();
  }
}
@Controller('auth')
export class SocialController {
  constructor(private readonly google: GoogleVerifier) {}
  @Post('google/login')
  googleLogin(@Body() b: { idToken: string }) { return this.google.verify(b.idToken); }
}
