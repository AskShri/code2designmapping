import { Service, Inject } from 'typedi';
@Service()
export class UserService {
  constructor(@Inject('userModel') private userModel) {}
  async byId(id: string) {
    return this.userModel.get(id);
  }
}
