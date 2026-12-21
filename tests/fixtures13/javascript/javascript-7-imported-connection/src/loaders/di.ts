import { Container } from 'typedi';
import AccountModel from '../models/account';
export default () => { Container.set('accountModel', AccountModel); };
