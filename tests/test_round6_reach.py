"""Round 6: ORM relations, association accessors, GraphQL resolvers and framework hooks join a route's reach."""
from code2design.pipeline import analyze


def reaches(ir, kinds=("store",)):
    names = {n["id"]: n["name"] for k in ("stores", "entities", "processes") for n in ir[k]}
    return {e["method"] + " " + e["path"]: sorted(names[x].split(": ")[-1] for x in e["reaches"] if x in names and x.startswith(kinds)) for e in ir["entry_points"]}


def test_jpa_eager_and_cascade_relations(tmp_path):
    d = tmp_path / "src/main/java/app"
    d.mkdir(parents=True)
    (tmp_path / "pom.xml").write_text("<project><artifactId>app</artifactId><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-data-jpa</artifactId></dependency></dependencies></project>")
    (d / "Owner.java").write_text("""package app;
import jakarta.persistence.*;
import java.util.*;
@Entity
@Table(name = "owners")
public class Owner {
	@Id private Integer id;
	@OneToMany(cascade = CascadeType.ALL, fetch = FetchType.EAGER)
	@JoinColumn(name = "owner_id")
	private final List<Pet> pets = new ArrayList<>();
	@OneToMany
	private List<Note> notes;
}
""")
    (d / "Pet.java").write_text("""package app;
import jakarta.persistence.*;
@Entity
@Table(name = "pets")
public class Pet {
	@Id private Integer id;
	@ManyToOne
	@JoinColumn(name = "type_id")
	private PetType type;
}
""")
    (d / "PetType.java").write_text('package app;\nimport jakarta.persistence.*;\n@Entity\n@Table(name = "types")\npublic class PetType {\n\t@Id private Integer id;\n}\n')
    (d / "Note.java").write_text('package app;\nimport jakarta.persistence.*;\n@Entity\n@Table(name = "notes")\npublic class Note {\n\t@Id private Integer id;\n}\n')
    (d / "OwnerRepository.java").write_text("package app;\nimport org.springframework.data.jpa.repository.JpaRepository;\npublic interface OwnerRepository extends JpaRepository<Owner, Integer> {\n}\n")
    (d / "OwnerController.java").write_text("""package app;
import org.springframework.web.bind.annotation.*;
@RestController
class OwnerController {
	private final OwnerRepository owners;
	OwnerController(OwnerRepository owners) { this.owners = owners; }
	@GetMapping("/owners/{id}")
	public Owner show(@PathVariable int id) {
		return this.owners.findById(id).get();
	}
	@PostMapping("/owners")
	public Owner create(@RequestBody Owner owner) {
		return this.owners.save(owner);
	}
}
""")
    r = reaches(analyze(str(tmp_path))[3])
    assert r["GET /owners/{id}"] == ["owners", "pets", "types"]      # eager one-to-many, then the default-eager many-to-one; the lazy notes are not loaded
    assert r["POST /owners"] == ["owners", "pets"]                   # the save cascades to pets only


def test_sequelize_association_accessors(tmp_path):
    (tmp_path / "package.json").write_text('{"main": "server.js", "dependencies": {"express": "4", "sequelize": "6", "mysql2": "3"}}')
    m = tmp_path / "models"
    m.mkdir()
    (m / "index.js").write_text("""
const Sequelize = require('sequelize')
const sequelize = new Sequelize('db', 'u', 'p', { dialect: 'mysql' })
const db = {}
db.user = require('./user.model.js')(sequelize, Sequelize)
db.role = require('./role.model.js')(sequelize, Sequelize)
db.role.belongsToMany(db.user, { through: 'user_roles' })
db.user.belongsToMany(db.role, { through: 'user_roles' })
module.exports = db
""")
    (m / "user.model.js").write_text("module.exports = (sequelize, Sequelize) => sequelize.define('users', { name: Sequelize.STRING })\n")
    (m / "role.model.js").write_text("module.exports = (sequelize, Sequelize) => sequelize.define('roles', { name: Sequelize.STRING })\n")
    (tmp_path / "server.js").write_text("""
const express = require('express')
const db = require('./models')
const User = db.user
const app = express()
app.get('/me', async (req, res) => {
  const user = await User.findByPk(req.query.id)
  res.json(await user.getRoles())
})
app.listen(3000)
""")
    assert reaches(analyze(str(tmp_path))[3])["GET /me"] == ["roles", "user_roles", "users"]


def test_typeorm_eager_relation_and_nest_middleware(tmp_path):
    (tmp_path / "package.json").write_text('{"dependencies": {"@nestjs/core": "10", "@nestjs/common": "10", "typeorm": "0.3", "@nestjs/typeorm": "10", "mysql2": "3"}}')
    s = tmp_path / "src"
    s.mkdir()
    (s / "article.entity.ts").write_text("""import { Entity, PrimaryGeneratedColumn, OneToMany } from 'typeorm';
import { Comment } from './comment.entity';
@Entity('article')
export class ArticleEntity {
  @PrimaryGeneratedColumn() id: number;
  @OneToMany(type => Comment, comment => comment.article, {eager: true})
  comments: Comment[];
}
""")
    (s / "comment.entity.ts").write_text("import { Entity, PrimaryGeneratedColumn } from 'typeorm';\n@Entity()\nexport class Comment {\n  @PrimaryGeneratedColumn() id: number;\n}\n")
    (s / "user.entity.ts").write_text("import { Entity, PrimaryGeneratedColumn } from 'typeorm';\n@Entity('user')\nexport class UserEntity {\n  @PrimaryGeneratedColumn() id: number;\n}\n")
    (s / "auth.middleware.ts").write_text("""import { Injectable, NestMiddleware, HttpException } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import { UserEntity } from './user.entity';
@Injectable()
export class AuthMiddleware implements NestMiddleware {
  constructor(@InjectRepository(UserEntity) private readonly userRepository: Repository<UserEntity>) {}
  async use(req, res, next) {
    if (!req.headers.authorization) { throw new HttpException('Not authorized.', 401); }
    req.user = await this.userRepository.findOne(1);
    next();
  }
}
""")
    (s / "article.controller.ts").write_text("""import { Controller, Get, Delete, Param } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import { ArticleEntity } from './article.entity';
@Controller('articles')
export class ArticleController {
  constructor(@InjectRepository(ArticleEntity) private readonly articleRepository: Repository<ArticleEntity>) {}
  @Get(':slug')
  async one(@Param('slug') slug) { return this.articleRepository.findOne({ slug }); }
  @Delete(':slug')
  async del(@Param('slug') slug) { return this.articleRepository.delete({ slug }); }
}
""")
    (s / "app.module.ts").write_text("""import { Module, NestModule, MiddlewareConsumer, RequestMethod } from '@nestjs/common';
import { ArticleController } from './article.controller';
import { AuthMiddleware } from './auth.middleware';
@Module({ controllers: [ArticleController] })
export class AppModule implements NestModule {
  configure(consumer: MiddlewareConsumer) {
    consumer.apply(AuthMiddleware).forRoutes({path: 'articles/:slug', method: RequestMethod.DELETE});
  }
}
""")
    (s / "main.ts").write_text("import { NestFactory } from '@nestjs/core';\nimport { AppModule } from './app.module';\nasync function bootstrap() { const app = await NestFactory.create(AppModule); await app.listen(3000); }\nbootstrap();\n")
    r = reaches(analyze(str(tmp_path))[3])
    assert r["GET /articles/{slug}"] == ["article", "comment"]       # the eager relation is loaded with the article
    assert r["DELETE /articles/{slug}"] == ["article", "user"]       # the middleware's lookup; a delete loads no relation


def test_dgs_graphql_endpoint_reaches_every_resolver(tmp_path):
    d = tmp_path / "src/main/java/app"
    d.mkdir(parents=True)
    (tmp_path / "pom.xml").write_text("<project><artifactId>app</artifactId><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-data-jpa</artifactId></dependency></dependencies></project>")
    for ent, table in (("Book", "books"), ("Author", "authors")):
        (d / f"{ent}.java").write_text(f'package app;\nimport jakarta.persistence.*;\n@Entity\n@Table(name = "{table}")\npublic class {ent} {{\n\t@Id private Integer id;\n}}\n')
        (d / f"{ent}Repository.java").write_text(f"package app;\nimport org.springframework.data.jpa.repository.JpaRepository;\npublic interface {ent}Repository extends JpaRepository<{ent}, Integer> {{\n}}\n")
    (d / "BookFetcher.java").write_text("""package app;
import com.netflix.graphql.dgs.*;
import java.util.List;
@DgsComponent
public class BookFetcher {
	private final BookRepository books;
	public BookFetcher(BookRepository books) { this.books = books; }
	@DgsQuery
	public List<Book> books() {
		return this.books.findAll();
	}
}
""")
    (d / "AuthorMutation.java").write_text("""package app;
import com.netflix.graphql.dgs.*;
@DgsComponent
public class AuthorMutation {
	private final AuthorRepository authors;
	public AuthorMutation(AuthorRepository authors) { this.authors = authors; }
	@DgsMutation
	public Author addAuthor(@InputArgument Author input) {
		return this.authors.save(input);
	}
}
""")
    assert reaches(analyze(str(tmp_path))[3]) == {"POST /graphql": ["authors", "books"]}


def test_sqlmodel_cascade_delete_and_mail_library(tmp_path):
    (tmp_path / "requirements.txt").write_text("fastapi\nsqlmodel\npsycopg\nemails\n")
    (tmp_path / "main.py").write_text("""import emails
from fastapi import FastAPI
from sqlmodel import Field, Relationship, Session, SQLModel, create_engine

engine = create_engine("postgresql://u@db/app")
app = FastAPI()


class User(SQLModel, table=True):
    id: int = Field(primary_key=True)
    items: list["Item"] = Relationship(back_populates="owner", cascade_delete=True)


class Item(SQLModel, table=True):
    id: int = Field(primary_key=True)
    owner_id: int = Field(foreign_key="user.id")
    owner: User | None = Relationship(back_populates="items")


@app.delete("/users/{user_id}")
def delete_user(user_id: int):
    with Session(engine) as session:
        user = session.get(User, user_id)
        session.delete(user)
        session.commit()


@app.post("/invite")
def invite(to: str):
    message = emails.Message(subject="hi", html="<p>hi</p>", mail_from="a@example.com")
    message.send(to=to, smtp={"host": "smtp.example.com"})
""")
    ir = analyze(str(tmp_path))[3]
    assert reaches(ir)["DELETE /users/{user_id}"] == ["item", "user"]
    assert reaches(ir, ("ext",))["POST /invite"] == ["SMTP mail relay"]


def test_fastify_decorated_client_index_names_and_guard(tmp_path):
    (tmp_path / "package.json").write_text('{"type": "module", "main": "server.js", "dependencies": {"fastify": "4", "fastify-plugin": "4", "@elastic/elasticsearch": "8", "undici": "5"}}')
    (tmp_path / "elastic.js").write_text("""import fp from 'fastify-plugin'
import { Client } from '@elastic/elasticsearch'
async function elastic (fastify) {
  const client = new Client({ node: 'http://es:9200' })
  const indices = { SHORTURL: 'short-urls' }
  fastify.decorate('elastic', client)
  fastify.decorate('indices', indices)
}
export default fp(elastic)
""")
    (tmp_path / "auth.js").write_text("""import fp from 'fastify-plugin'
import { Client } from 'undici'
async function auth (fastify) {
  const client = new Client('https://api.github.com')
  fastify.decorate('authorize', authorize)
  fastify.decorate('isUserAllowed', isUserAllowed)
  async function authorize (req, reply) {
    if (!req.cookies.session) throw new Error('unauthorized')
    await fastify.isUserAllowed(req.cookies.session)
  }
  async function isUserAllowed (token) {
    return client.request({ method: 'GET', path: '/user/emails' })
  }
}
export default fp(auth)
""")
    (tmp_path / "server.js").write_text("""import Fastify from 'fastify'
import elastic from './elastic.js'
import auth from './auth.js'
const fastify = Fastify()
await fastify.register(elastic)
await fastify.register(auth)
const { elastic: es, indices, authorize } = fastify
fastify.get('/urls', { onRequest: authorize }, async () => fastify.elastic.search({ index: indices.SHORTURL }))
await fastify.listen({ port: 3000 })
""")
    (tmp_path / "routes.js").write_text("""export default async function routes (fastify) {
  const { elastic, indices } = fastify
  fastify.get('/count', async () => elastic.count({ index: indices.SHORTURL }))
}
""")
    ir = analyze(str(tmp_path))[3]
    assert any(s["name"].endswith("short-urls") for s in ir["stores"])            # the index name, through the decorated object
    assert reaches(ir, ("ext",)).get("GET /urls") == ["api.github.com"]            # the guard's call through a decorated function


def test_aspnet_external_providers_claims_transformation_and_app_map(tmp_path):
    (tmp_path / "Api.csproj").write_text('<Project Sdk="Microsoft.NET.Sdk.Web"><ItemGroup><PackageReference Include="Microsoft.EntityFrameworkCore.Sqlite" Version="8.0.0" /></ItemGroup></Project>')
    (tmp_path / "Program.cs").write_text("""using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using System.Security.Claims;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDbContext<AppDb>(o => o.UseSqlite("Data Source=app.db"));
builder.Services.AddAuthentication().AddGitHub(o => { }).AddGoogle(o => { });
var app = builder.Build();
app.Map("/", () => Results.Redirect("/docs"));
app.MapGet("/login/{provider}", (string provider) =>
{
    return Results.Challenge(properties: new() { RedirectUri = "/" }, authenticationSchemes: [provider]);
});
app.MapGet("/todos", async (AppDb db) => await db.Todos.ToListAsync()).RequireAuthorization();
app.MapGet("/open", () => "ok");
app.Run();

public class Todo { public int Id { get; set; } }
public class AppUser : IdentityUser { }
public class AppDb : Microsoft.AspNetCore.Identity.EntityFrameworkCore.IdentityDbContext<AppUser>
{
    public AppDb(DbContextOptions<AppDb> o) : base(o) { }
    public DbSet<Todo> Todos => Set<Todo>();
}

public sealed class UserLoader(UserManager<AppUser> userManager) : IClaimsTransformation
{
    public async Task<ClaimsPrincipal> TransformAsync(ClaimsPrincipal principal)
    {
        await userManager.FindByIdAsync("1");
        return principal;
    }
}
""")
    ir = analyze(str(tmp_path))[3]
    eps = {e["method"] + " " + e["path"] for e in ir["entry_points"]}
    assert "ANY /" in eps
    assert reaches(ir, ("ext",))["GET /login/{provider}"] == ["GitHub", "Google"]
    r = reaches(ir)
    assert r["GET /todos"] == ["AspNetUsers", "Todo"] and r["GET /open"] == []     # the claims transformation runs for guarded routes only
