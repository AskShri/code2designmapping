export const isRelationalDatabase = ['postgres', 'mysql'].includes(process.env.DATABASE_TYPE ?? '');
export const fileDriver = process.env.FILE_DRIVER ?? 'local';
