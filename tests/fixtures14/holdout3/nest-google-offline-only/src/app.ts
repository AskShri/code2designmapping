import { Controller, Post, Get, Module, Body, Injectable } from '@nestjs/common';
import { OAuth2Client } from 'google-auth-library';
@Injectable()
export class GoogleService {
  private client = new OAuth2Client({ clientId: 'x' });
  url() { return this.client.generateAuthUrl({ scope: ['email'] }); }
}
@Controller('g')
export class GController {
  constructor(private readonly g: GoogleService) {}
  @Get('url') u() { return this.g.url(); }
}
@Module({ controllers: [GController], providers: [GoogleService] })
export class AppModule {}
