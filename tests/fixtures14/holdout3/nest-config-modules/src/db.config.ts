export const isDocumentDatabase = ['mongodb'].includes(process.env.DATABASE_TYPE ?? '');
export const fileDriver = process.env.FILE_DRIVER ?? 'local';
export const typeOrmOptions = { type: 'postgres', url: process.env.DATABASE_URL };
