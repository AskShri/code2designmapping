import { StorageEngine } from 'multer';
export function storageFor(name: string): StorageEngine { return require('./engines')[name]; }
