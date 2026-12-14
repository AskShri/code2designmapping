import { Controller, Post, Get, Module, Body, Injectable } from '@nestjs/common';
import { OAuth2Client } from 'google-auth-library';
@Injectable()
export class GoogleService {
  private client = new OAuth2Client({ clientId: 'x' });
  url() { return this.client.generateAuthUrl({ scope: ['email'] }); }
  async login(idToken: string) { return (await this.client.verifyIdToken({ idToken })).getPayload(); }
}
@Controller('g')
export class GController {
  constructor(private readonly g: GoogleService) {}
  @Get('url') u() { return this.g.url(); }
  @Post('login') l(@Body() b: { idToken: string }) { return this.g.login(b.idToken); }
}
@Module({ controllers: [GController], providers: [GoogleService] })
export class AppModule {}
