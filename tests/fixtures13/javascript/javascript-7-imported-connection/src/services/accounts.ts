import { Service, Inject } from 'typedi';
@Service()
export class AccountService {
  constructor(@Inject('accountModel') private accountModel) {}
  async byId(id: string) { return this.accountModel.findById(id); }
}
