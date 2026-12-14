import { Body, Controller, Injectable, Post } from '@nestjs/common';
@Injectable()
export class ProfileService {
  private baseUrl = 'https://graph.facebook.com';
  setBase(url: string) { this.baseUrl = url; }
  async byToken(token: string) {
    const profileUrl = new URL(`${this.baseUrl}/me`);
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
