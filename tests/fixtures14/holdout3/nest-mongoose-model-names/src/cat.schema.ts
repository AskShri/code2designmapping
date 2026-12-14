import { Prop, Schema, SchemaFactory } from '@nestjs/mongoose';
import { HydratedDocument } from 'mongoose';
export type CatDocument = HydratedDocument<Cat>;
@Schema()
export class Cat { @Prop() name: string; }
export const CatSchema = SchemaFactory.createForClass(Cat);
@Schema()
export class Person { @Prop() name: string; }
export const PersonSchema = SchemaFactory.createForClass(Person);
@Schema({ collection: 'felines' })
export class Feline { @Prop() name: string; }
export const FelineSchema = SchemaFactory.createForClass(Feline);
