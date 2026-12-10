import express from 'express';
import passport from 'passport';
import { publicRoutes, adminRoutes } from './routes';
const app = express();
app.use(express.json());
app.use('/api', publicRoutes());
app.use('/api/admin', passport.authenticate('jwt', { session: false }), adminRoutes());
app.listen(3000);
