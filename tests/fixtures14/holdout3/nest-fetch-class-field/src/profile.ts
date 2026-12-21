import { Body, Controller, Injectable, Post } from '@nestjs/common';
@Injectable()
export class ProfileService {
  private readonly baseUrl = 'https://graph.facebook.com';
  private readonly apiVersion = 'v23.0';
  // expected: outbound entity graph.facebook.com
  async byToken(token: string) {
    const profileUrl = new URL(`${this.baseUrl}/${this.apiVersion}/me`);
    profileUrl.searchParams.set('access_token', token);
    const response = await fetch(profileUrl.toString(), { method: 'GET' });
    return response.json();
  }
}
@Controller('profile')
export class ProfileController {
  constructor(private readonly profiles: ProfileService) {}
  @Post()
  get(@Body() body: { token: string }) { return this.profiles.byToken(body.token); }
}
