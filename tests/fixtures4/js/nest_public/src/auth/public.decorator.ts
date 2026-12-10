import { applyDecorators, SetMetadata } from '@nestjs/common';
import { ApiOperation } from '@nestjs/swagger';

export const IS_PUBLIC_KEY = 'isPublic';
export const Public = () => SetMetadata(IS_PUBLIC_KEY, true);
// same marker under a project-specific name
export const OpenRoute = () => SetMetadata(IS_PUBLIC_KEY, true);
// composite decorator that applies the marker
export const ApiPublic = (options: { summary?: string } = {}) =>
  applyDecorators(Public(), ApiOperation({ summary: options.summary }));
