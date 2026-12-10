import mongoose from 'mongoose';
export const db = mongoose.createConnection(process.env.MONGO_URL!);
