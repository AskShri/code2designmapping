import { Injectable } from '@nestjs/common';
import { OAuth2Client } from 'google-auth-library';
// verifyIdToken fetches Google's signing certificates
@Injectable()
export class GoogleVerifier {
  private google: OAuth2Client;
  constructor() { this.google = new OAuth2Client(process.env.GOOGLE_CLIENT_ID, process.env.GOOGLE_CLIENT_SECRET); }
  async verify(idToken: string) {
    const ticket = await this.google.verifyIdToken({ idToken, audience: [process.env.GOOGLE_CLIENT_ID] });
    return ticket.getPayload();
  }
}
