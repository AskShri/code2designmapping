import { Request, Response } from 'express';
import { UserService } from '../services/user.service';
export class UserController {
  private readonly users = new UserService();
  public list = async (req: Request, res: Response) => { res.json(await this.users.findAll()); };
}
