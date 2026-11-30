import { Controller, Get, Post, Put, Delete, Patch, Param, UseGuards } from '@nestjs/common';
import { AuthGuard } from '@nestjs/passport';
import { ApiResponse } from '@nestjs/swagger';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import { RolesGuard } from './roles.guard';
import { User } from './user.entity';

@Controller('admin')
export class AdminController {
  constructor(@InjectRepository(User) private readonly users: Repository<User>) {}

  // 1. multi-line @UseGuards below the route decorator (the original finding)
  @Get('users')
  @UseGuards(
    AuthGuard('jwt'),
    RolesGuard,
  )
  listUsers() {
    return this.users.find();
  }

  // 2. multi-line @UseGuards above the route decorator
  @UseGuards(
    AuthGuard('jwt'),
    RolesGuard,
  )
  @Post('users')
  createUser() {
    return this.users.save({});
  }

  // 3. multi-line route decorator
  @Put(
    'users/:id',
  )
  @UseGuards(AuthGuard('jwt'), RolesGuard)
  updateUser(@Param('id') id: string) {
    return this.users.update(id, {});
  }

  // 4. another multi-line decorator between the route decorator and the method
  @Delete('users/:id')
  @ApiResponse({
    status: 204,
    description: 'deleted',
  })
  @UseGuards(AuthGuard('jwt'), RolesGuard)
  deleteUser(@Param('id') id: string) {
    return this.users.delete(id);
  }

  // 5. comment line between the decorators and the method
  @Patch('users/:id')
  @UseGuards(AuthGuard('jwt'), RolesGuard)
  // partial update
  patchUser(@Param('id') id: string) {
    return this.users.update(id, {});
  }

  // 6. control: everything on one line each (works today)
  @Get('users/:id')
  @UseGuards(AuthGuard('jwt'), RolesGuard)
  getUser(@Param('id') id: string) {
    return this.users.findOneBy({ id });
  }
}
