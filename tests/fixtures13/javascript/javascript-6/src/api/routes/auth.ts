import { Router, Request, Response } from 'express';
import { Container } from 'typedi';
import AuthService from '../../services/auth';
export default () => {
  const route = Router();
  route.post('/signin', async (req: Request, res: Response) => {
    const authServiceInstance = Container.get(AuthService);
    const { user, token } = await authServiceInstance.SignIn(req.body.email, req.body.password);
    return res.json({ user, token });
  });
  return route;
};
