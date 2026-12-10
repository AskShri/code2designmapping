import { Service, Inject } from 'typedi';
@Service()
export default class AuthService {
  constructor(@Inject('userModel') private userModel: Models.UserModel) {}
  public async SignIn(email: string, password: string) {
    const userRecord = await this.userModel.findOne({ email });
    return { user: userRecord, token: 'x' };
  }
}
