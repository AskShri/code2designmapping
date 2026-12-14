import express from 'express';
import cors from 'cors';
import routes from '../api';
import authRoutes from '../api/routes/auth';
import config from '../config';
export default ({ app }: { app: express.Application }) => {
  app.get('/status', (req, res) => { res.status(200).end(); });
  app.use(cors());
  app.use(express.json());
  app.use(config.api.prefix, routes());
  app.use('/oauth', authRoutes());
};
