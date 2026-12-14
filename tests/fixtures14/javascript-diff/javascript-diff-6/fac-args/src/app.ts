import express from 'express';
import passport from 'passport';
import { publicRoutes, adminRoutes } from './routes';
import { db } from './db';
const app = express();
app.use(express.json());
app.use('/api', publicRoutes(db));
app.use('/api/admin', passport.authenticate('jwt', { session: false }), adminRoutes(db));
app.listen(3000);
