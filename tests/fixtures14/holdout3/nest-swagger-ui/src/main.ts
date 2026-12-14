import { NestFactory } from '@nestjs/core';
import { DocumentBuilder, SwaggerModule } from '@nestjs/swagger';
import { AppModule } from './app.module';

async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  const document = SwaggerModule.createDocument(app, new DocumentBuilder().setTitle('API').build());
  // @nestjs/swagger >= 7 registers: GET /docs, /docs/index.html, /docs/swagger-ui-init.js,
  // /docs/docs/swagger-ui-init.js, /docs-json, /docs-yaml
  SwaggerModule.setup('docs', app, document);
  await app.listen(3000);
}
void bootstrap();
