import { Router } from 'express';
import { UserController } from '../controllers/user.controller';
export class UserRoute {
  public router = Router();
  public user = new UserController();
  constructor() { this.router.get('/', this.user.list); }
}
