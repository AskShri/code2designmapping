import { expressjwt as jwt } from 'express-jwt';
import config from '../../config';
const isAuth = jwt({ secret: config.jwtSecret, algorithms: ['HS256'] });
export default isAuth;
