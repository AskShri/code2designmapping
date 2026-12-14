import { Body, Controller, Injectable, Post, Get } from '@nestjs/common';
@Injectable()
export class ProfileService {
  private readonly baseUrl: string;
  constructor() { this.baseUrl = 'https://api.github.com'; }
  async byToken(token: string) {
    const u = new URL('/user', this.baseUrl);
    return (await fetch(u, { headers: { a: token } })).json();
  }
  async other() {
    return (await fetch(new URL('repos', 'https://api.gitlab.com/v4/').href)).json();
  }
  async rel(p: string) {
    const x = new URL(p, 'https://example.org/base/');
    return fetch(String(x));
  }
}
@Controller('profile')
export class ProfileController {
  constructor(private readonly profiles: ProfileService) {}
  @Post() get(@Body() body: { token: string }) { return this.profiles.byToken(body.token); }
  @Get('o') o() { return this.profiles.other(); }
  @Get('r') r() { return this.profiles.rel('x'); }
}
