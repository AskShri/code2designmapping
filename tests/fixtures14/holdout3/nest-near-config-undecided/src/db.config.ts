export const isDocumentDatabase = process.env.DATABASE_TYPE === 'mongodb';
export const fileDriver = process.env.FILE_DRIVER ?? 'local';
export const typeOrmOptions = { type: 'postgres', url: process.env.DATABASE_URL };
