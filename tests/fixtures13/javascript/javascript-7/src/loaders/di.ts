import { Container } from 'typedi';
import { UserModel } from '../models/user';
export default () => {
  Container.set('userModel', UserModel);
};
