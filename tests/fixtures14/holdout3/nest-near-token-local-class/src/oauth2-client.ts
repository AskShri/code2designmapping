export class OAuth2Client {
  async verifyIdToken(opts: { idToken: string }) { return { getPayload: () => ({ sub: opts.idToken }) }; }
}
