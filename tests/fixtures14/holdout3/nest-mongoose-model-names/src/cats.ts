import { Controller, Get, Injectable, Module } from '@nestjs/common';
import { InjectModel, MongooseModule } from '@nestjs/mongoose';
import { Model } from 'mongoose';
import { Cat, CatDocument, CatSchema, Person, PersonSchema, FelineSchema } from './cat.schema';
@Injectable()
export class CatsService {
  constructor(@InjectModel(Cat.name) private catModel: Model<CatDocument>, @InjectModel(Person.name) private personModel: Model<Person>,
              @InjectModel('Kitten') private kittenModel: Model<CatDocument>) {}
  findAll() { return this.catModel.find().exec(); }
  people() { return this.personModel.find().exec(); }
  kittens() { return this.kittenModel.find().exec(); }
}
@Controller('cats')
export class CatsController {
  constructor(private s: CatsService) {}
  @Get() all() { return this.s.findAll(); }
  @Get('people') p() { return this.s.people(); }
  @Get('kittens') k() { return this.s.kittens(); }
}
@Module({ imports: [MongooseModule.forRoot('mongodb://localhost/nest'), MongooseModule.forFeature([{ name: Cat.name, schema: CatSchema }, { name: Person.name, schema: PersonSchema }, { name: 'Kitten', schema: FelineSchema }])], controllers: [CatsController], providers: [CatsService] })
export class AppModule {}
