const request = require('supertest');
describe('health', () => {
  it('answers', async () => {
    await request('http://localhost:3000').get('/health').expect(200);
  });
});
