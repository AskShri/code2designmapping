import { Controller, Get, Module, Injectable } from '@nestjs/common';
import { OAuth2Client } from 'google-auth-library';
import { useClient } from './helper';
@Injectable()
export class GoogleService {
  private client = new OAuth2Client({ clientId: 'x' });
  url() { return this.client.generateAuthUrl({ scope: ['email'] }); }
  other() { return useClient(this.client); }
}
@Controller('g')
export class GController {
  constructor(private readonly g: GoogleService) {}
  @Get('url') u() { return this.g.url(); }
  @Get('other') o() { return this.g.other(); }
}
@Module({ controllers: [GController], providers: [GoogleService] })
export class AppModule {}
