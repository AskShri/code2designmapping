import * as dynamoose from 'dynamoose';
const UserSchema = new dynamoose.Schema({ id: String, email: String, name: String });
export const UserModel = dynamoose.model('User', UserSchema);
