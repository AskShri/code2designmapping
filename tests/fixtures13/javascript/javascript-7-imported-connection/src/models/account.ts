import { db } from '../db';
const S = new db.base.Schema({ name: String });
export default db.model('Account', S);
