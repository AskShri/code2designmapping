import { Injectable } from '@nestjs/common';
import appleSigninAuth from 'apple-signin-auth';
// verifyIdToken fetches Apple's JWKS from appleid.apple.com
@Injectable()
export class AppleVerifier {
  async verify(idToken: string) {
    return appleSigninAuth.verifyIdToken(idToken, { audience: process.env.APPLE_AUDIENCE });
  }
}
