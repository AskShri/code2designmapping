"""Round 12: behaviours added after the hold-out evaluation on five unseen applications."""
import os
from code2design.pipeline import analyze


def _write(root, files):
    for rel, text in files.items():
        p = os.path.join(root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as fh:
            fh.write(text)
    return str(root)


def _reach(ir):
    names = {n["id"]: (n.get("logical_name") or n.get("name") or "*") for k in ("stores", "entities") for n in ir[k]}
    return {f"{e['method']} {e['path']}": {names[t] for t in e.get("reaches", []) if t in names} for e in ir["entry_points"]}


CS = {
    "App.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"><ItemGroup><PackageReference Include="Microsoft.EntityFrameworkCore.Sqlite" Version="8.0.0" />'
                  '<PackageReference Include="Swashbuckle.AspNetCore" Version="6.5.0" /></ItemGroup></Project>',
    "Program.cs": 'var builder = WebApplication.CreateBuilder(args);\n'
                  'builder.Services.AddControllers(opt =>\n{\n    opt.Conventions.Add(new PrefixConvention(builder.Configuration["P"] ?? "api"));\n});\n'
                  'var app = builder.Build();\napp.MapControllers();\napp.UseSwagger();\n'
                  'if (app.Environment.IsDevelopment())\n{\n    app.UseSwaggerUI(c => c.RoutePrefix = "docs");\n}\napp.Run();\n',
    "PrefixConvention.cs": 'using Microsoft.AspNetCore.Mvc.ApplicationModels;\nnamespace App;\n'
                           'public class PrefixConvention(string prefix) : IApplicationModelConvention\n{\n'
                           '    private readonly AttributeRouteModel _p = new(new RouteAttribute(prefix));\n'
                           '    public void Apply(ApplicationModel application)\n    {\n'
                           '        foreach (var s in application.Controllers.SelectMany(c => c.Selectors))\n'
                           '            s.AttributeRouteModel = AttributeRouteModel.CombineAttributeRouteModel(_p, s.AttributeRouteModel);\n    }\n}\n',
    "Db.cs": 'using Microsoft.EntityFrameworkCore;\nnamespace App;\n'
             'public class Author { public int Id { get; set; } public string Name { get; set; } }\n'
             'public class Tag { public int Id { get; set; } }\n'
             'public class Note { public int Id { get; set; } }\n'
             'public class Post\n{\n    public int Id { get; set; }\n    public Author Writer { get; set; }\n    public List<Tag> Tags { get; set; }\n}\n'
             'public class Db : DbContext\n{\n    public DbSet<Post> Posts { get; set; }\n    public DbSet<Author> Authors { get; set; }\n'
             '    public DbSet<Tag> Tags { get; set; }\n    public DbSet<Note> Notes { get; set; }\n}\n'
             'public static class PostQueries\n{\n    public static IQueryable<Post> Full(this DbSet<Post> posts) =>\n        posts\n            .Include(x => x.Writer);\n}\n',
    "Features/Posts/List.cs": 'using Mediator;\nnamespace App.Features.Posts;\npublic class List\n{\n    public record Query : IRequest<int>;\n'
                              '    public class QueryHandler(Db db) : IRequestHandler<Query, int>\n    {\n'
                              '        public async ValueTask<int> Handle(Query q, CancellationToken ct)\n        {\n'
                              '            var all = db.Posts.AsNoTracking();\n            all = all.Where(x => x.Tags.Any());\n            return await all.CountAsync(ct);\n        }\n    }\n}\n',
    "Features/Posts/Details.cs": 'using Mediator;\nnamespace App.Features.Posts;\npublic class Details\n{\n    public record Query(int Id) : IRequest<int>;\n'
                                 '    public class QueryHandler(Db db) : IRequestHandler<Query, int>\n    {\n'
                                 '        public async ValueTask<int> Handle(Query q, CancellationToken ct)\n        {\n'
                                 '            var p = await db\n                .Posts.Full()\n                .FirstAsync(ct);\n            return 1;\n        }\n    }\n}\n',
    "Features/Notes/List.cs": 'using Mediator;\nnamespace App.Features.Notes;\npublic class List\n{\n    public record Query : IRequest<int>;\n'
                              '    public class QueryHandler(Db db) : IRequestHandler<Query, int>\n    {\n'
                              '        public async ValueTask<int> Handle(Query q, CancellationToken ct) => await db.Notes.CountAsync(ct);\n    }\n}\n',
    "Features/Posts/PostsController.cs": 'using Mediator;\nusing Microsoft.AspNetCore.Mvc;\nnamespace App.Features.Posts;\n[Route("posts")]\n'
                                         'public class PostsController(IMediator mediator) : Controller\n{\n'
                                         '    [HttpGet]\n    public ValueTask<int> Get(CancellationToken ct) => mediator.Send(new List.Query(), ct);\n\n'
                                         '    [HttpGet("{id}")]\n    public ValueTask<int> Get(int id, CancellationToken ct) =>\n        mediator.Send(new Details.Query(id), ct);\n}\n',
    "Features/Notes/NotesController.cs": 'using Mediator;\nusing Microsoft.AspNetCore.Mvc;\nnamespace App.Features.Notes;\n[Route("notes")]\n'
                                         'public class NotesController(IMediator mediator) : Controller\n{\n'
                                         '    [HttpGet]\n    public ValueTask<int> Get(CancellationToken ct) => mediator.Send(new List.Query(), ct);\n}\n',
}


def test_csharp_prefix_convention_nested_handlers_overloads_and_related_tables(tmp_path):
    ir = analyze(_write(tmp_path, CS))[3]
    r = _reach(ir)
    # the convention's prefix applies to every controller; same-named nested requests go to their own feature
    assert r["GET /api/notes"] == {"Note"}
    # a navigation property used in a LINQ lambda joins the related table
    assert r["GET /api/posts"] == {"Post", "Tag"}
    # the overload declared with this route; a query extension's Include; a chain broken after the receiver
    assert r["GET /api/posts/{id}"] == {"Post", "Author"}
    # a DbSet parameter of an extension method is not a table of its own
    assert {s["logical_name"] for s in ir["stores"]} == {"Post", "Author", "Tag", "Note"}
    eps = {f"{e['method']} {e['path']}": e for e in ir["entry_points"]}
    assert eps["GET /swagger/{documentName}/swagger.json"]["infrastructure"] and not eps["GET /swagger/{documentName}/swagger.json"].get("conditional")
    assert eps["GET /docs"].get("conditional") and eps["GET /docs/index.html"]["provided_by"] == "Swashbuckle.AspNetCore" and "GET /docs/*" in eps


def test_fastapi_dependency_factory_settings_prefix_and_named_queries(tmp_path):
    root = _write(tmp_path, {
        "requirements.txt": "fastapi\naiosql\nasyncpg\n",
        "app/config.py": "from pydantic import BaseSettings\n\n\nclass Settings(BaseSettings):\n    api_prefix: str = \"/api\"\n\n\nsettings = Settings()\n",
        "app/queries/users.sql": "-- name: get-user^\nSELECT id FROM users WHERE id = :id;\n\n-- name: add-visit!\nINSERT INTO visits (user_id) VALUES (:id);\n",
        "app/repo.py": "import pathlib\nimport aiosql\n\nqueries = aiosql.from_path(pathlib.Path(__file__).parent / \"queries\", \"asyncpg\")\n\n\n"
                       "class UsersRepo:\n    def __init__(self, conn):\n        self.conn = conn\n\n"
                       "    async def get(self, uid):\n        return await queries.get_user(self.conn, id=uid)\n\n"
                       "    async def visit(self, uid):\n        return await queries.add_visit(self.conn, id=uid)\n",
        "app/deps.py": "from fastapi import Depends\nfrom app.repo import UsersRepo\n\n\ndef get_repo():\n    return UsersRepo(None)\n\n\n"
                       "def get_current_user_dep(*, required: bool = True):\n    return _current_user if required else _current_user_optional\n\n\n"
                       "async def _current_user(repo: UsersRepo = Depends(get_repo)):\n    return await repo.get(1)\n\n\n"
                       "async def _current_user_optional(repo: UsersRepo = Depends(get_repo)):\n    return None\n",
        "app/main.py": "from fastapi import APIRouter, Depends, FastAPI\nfrom app.config import settings\nfrom app.deps import get_current_user_dep, get_repo\nfrom app.repo import UsersRepo\n\n"
                       "router = APIRouter()\n\n\n@router.get(\"/me\")\nasync def me(user=Depends(get_current_user_dep())):\n    return user\n\n\n"
                       "@router.get(\"/feed\")\nasync def feed(user=Depends(get_current_user_dep(required=False))):\n    return []\n\n\n"
                       "@router.post(\"/visit\")\nasync def visit(repo: UsersRepo = Depends(get_repo)):\n    return await repo.visit(1)\n\n\n"
                       "app = FastAPI()\napp.include_router(router, prefix=settings.api_prefix)\n"})
    ir = analyze(root)[3]
    r = _reach(ir)
    # the prefix is a settings field; the factory's returned dependency runs for the route; the named query's table
    assert r["GET /api/me"] == {"users"}
    # a parameter annotated with a repository class resolves its method; the write goes to the statement's table
    assert r["POST /api/visit"] == {"visits"}
    ctl = {c["id"]: c["kind"] for c in ir["controls"]}
    auth = {f"{e['method']} {e['path']}": [ctl[c] for c in e["controls"]] for e in ir["entry_points"]}
    assert "authn" in auth["GET /api/me"] and "authn" not in auth["GET /api/feed"]      # required=False lets anonymous callers through


def test_jpa_lazy_getter_and_count_queries(tmp_path):
    base = "src/main/java/a/"
    root = _write(tmp_path, {
        "pom.xml": "<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-data-jpa</artifactId></dependency>"
                   "<dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency>"
                   "<dependency><groupId>mysql</groupId><artifactId>mysql-connector-java</artifactId></dependency></dependencies></project>",
        base + "User.java": 'package a;\nimport javax.persistence.*;\nimport java.util.*;\n@Entity\n@Table(name = "users")\npublic class User {\n  @Id Long id;\n'
                            '  @ManyToMany(fetch = FetchType.LAZY)\n  @JoinTable(name = "user_roles")\n  private Set<Role> roles = new HashSet<>();\n'
                            '  public Set<Role> getRoles() { return roles; }\n}\n',
        base + "Role.java": 'package a;\nimport javax.persistence.*;\n@Entity\n@Table(name = "roles")\npublic class Role {\n  @Id Long id;\n}\n',
        base + "Poll.java": 'package a;\nimport javax.persistence.*;\nimport java.util.*;\n@Entity\n@Table(name = "polls")\npublic class Poll {\n  @Id Long id;\n'
                            '  @OneToMany(fetch = FetchType.EAGER)\n  private List<Choice> choices;\n}\n',
        base + "Choice.java": 'package a;\nimport javax.persistence.*;\n@Entity\n@Table(name = "choices")\npublic class Choice {\n  @Id Long id;\n}\n',
        base + "UserRepository.java": "package a;\nimport org.springframework.data.jpa.repository.JpaRepository;\npublic interface UserRepository extends JpaRepository<User, Long> {}\n",
        base + "PollRepository.java": "package a;\nimport org.springframework.data.jpa.repository.JpaRepository;\npublic interface PollRepository extends JpaRepository<Poll, Long> {\n  long countByCreatedBy(Long id);\n}\n",
        base + "Api.java": 'package a;\nimport org.springframework.web.bind.annotation.*;\n@RestController\npublic class Api {\n'
                           '  private final UserRepository users;\n  private final PollRepository polls;\n'
                           '  Api(UserRepository users, PollRepository polls) { this.users = users; this.polls = polls; }\n'
                           '  @GetMapping("/roles/{id}")\n  public int roles(@PathVariable Long id) {\n    User user = users.findById(id).get();\n    return user.getRoles().size();\n  }\n'
                           '  @GetMapping("/count/{id}")\n  public long count(@PathVariable Long id) {\n    return polls.countByCreatedBy(id);\n  }\n'
                           '  @GetMapping("/polls/{id}")\n  public Poll poll(@PathVariable Long id) {\n    return polls.findById(id).get();\n  }\n}\n'})
    r = _reach(analyze(root)[3])
    assert r["GET /roles/{id}"] == {"users", "roles", "user_roles"}      # the lazy relation is fetched at the getter
    assert r["GET /count/{id}"] == {"polls"}                              # a count returns no entity, nothing is fetched with it
    assert r["GET /polls/{id}"] == {"polls", "choices"}


def test_go_sql_in_variables_and_interface_fields(tmp_path):
    root = _write(tmp_path, {
        "go.mod": "module example.com/app\n\ngo 1.22\n\nrequire github.com/labstack/echo/v4 v4.11.0\n",
        "main.go": 'package main\n\nimport (\n\t"database/sql"\n\n\t"github.com/labstack/echo/v4"\n\t"example.com/app/store"\n\t"example.com/app/svc"\n)\n\n'
                   'func main() {\n\tdb, _ := sql.Open("mysql", "dsn")\n\te := echo.New()\n\ts := svc.New(store.NewItems(db), store.NewOwners(db))\n'
                   '\te.GET("/items", func(c echo.Context) error { return s.Fetch(c.Request().Context()) })\n'
                   '\te.DELETE("/items/:id", func(c echo.Context) error { return s.Delete(c.Request().Context(), 1) })\n\te.Start(":8080")\n}\n',
        "svc/svc.go": 'package svc\n\nimport "context"\n\n'
                      'type ItemRepo interface {\n\tFetch(ctx context.Context) error\n\tGetByID(ctx context.Context, id int64) error\n\tDelete(ctx context.Context, id int64) error\n}\n\n'
                      'type OwnerRepo interface {\n\tGetByID(ctx context.Context, id int64) error\n}\n\n'
                      'type Service struct {\n\titems  ItemRepo\n\towners OwnerRepo\n}\n\n'
                      'func New(i ItemRepo, o OwnerRepo) *Service { return &Service{items: i, owners: o} }\n\n'
                      'func (a *Service) fill(ctx context.Context) error {\n\tm := map[int64]int{}\n\tfor id := range m {\n\t\tgo func() {\n\t\t\t_ = a.owners.GetByID(ctx, id)\n\t\t}()\n\t}\n'
                      '\tif a, ok := m[1]; ok {\n\t\t_ = a\n\t}\n\treturn nil\n}\n\n'
                      'func (a *Service) Fetch(ctx context.Context) error {\n\tif err := a.items.Fetch(ctx); err != nil {\n\t\treturn err\n\t}\n\treturn a.fill(ctx)\n}\n\n'
                      'func (a *Service) GetByID(ctx context.Context, id int64) error {\n\tif err := a.items.GetByID(ctx, id); err != nil {\n\t\treturn err\n\t}\n\treturn a.owners.GetByID(ctx, id)\n}\n\n'
                      'func (a *Service) Delete(ctx context.Context, id int64) error {\n\tif err := a.items.GetByID(ctx, id); err != nil {\n\t\treturn err\n\t}\n\treturn a.items.Delete(ctx, id)\n}\n',
        "store/store.go": 'package store\n\nimport (\n\t"context"\n\t"database/sql"\n)\n\n'
                          'type Items struct{ db *sql.DB }\n\nfunc NewItems(db *sql.DB) *Items { return &Items{db} }\n\n'
                          'func (m *Items) run(ctx context.Context, query string, args ...interface{}) error {\n\t_, err := m.db.QueryContext(ctx, query, args...)\n\treturn err\n}\n\n'
                          'func (m *Items) Fetch(ctx context.Context) error {\n\tquery := `SELECT id FROM item ORDER BY id`\n\treturn m.run(ctx, query)\n}\n\n'
                          'func (m *Items) GetByID(ctx context.Context, id int64) error {\n\tquery := `SELECT id FROM item WHERE id = ?`\n\treturn m.run(ctx, query, id)\n}\n\n'
                          'func (m *Items) Delete(ctx context.Context, id int64) error {\n\tquery := "DELETE FROM item WHERE id = ?"\n\treturn m.run(ctx, query, id)\n}\n\n'
                          'type Owners struct{ db *sql.DB }\n\nfunc NewOwners(db *sql.DB) *Owners { return &Owners{db} }\n\n'
                          'func (m *Owners) GetByID(ctx context.Context, id int64) error {\n\tquery := `SELECT id FROM owner WHERE id = ?`\n\t_, err := m.db.QueryContext(ctx, query, id)\n\treturn err\n}\n'})
    r = _reach(analyze(root)[3])
    # SQL held in a variable names its table; the closure sees the receiver even though a nested block reuses its name
    assert r["GET /items"] == {"item", "owner"}
    # Service has the same method names as ItemRepo, but its field holds another type: no call back into Service.GetByID
    assert r["DELETE /items/{id}"] == {"item"}


def test_express_config_prefix_router_factory_and_container_models(tmp_path):
    root = _write(tmp_path, {
        "package.json": '{"dependencies": {"express": "4", "mongoose": "6", "typedi": "0.10"}}',
        "src/config/index.ts": "export default {\n  port: 3000,\n  api: {\n    prefix: '/api',\n  },\n};\n",
        "src/models/user.ts": "import mongoose from 'mongoose';\nconst User = new mongoose.Schema({ name: String });\nexport default mongoose.model('User', User);\n",
        "src/services/auth.ts": "import { Service, Inject } from 'typedi';\n@Service()\nexport default class AuthService {\n  constructor(@Inject('userModel') private userModel) {}\n"
                                "  public async SignUp(input) {\n    return this.userModel.create(input);\n  }\n}\n",
        "src/api/routes/auth.ts": "import { Router } from 'express';\nimport { Container } from 'typedi';\nimport AuthService from '../../services/auth';\nconst route = Router();\n"
                                  "export default (app: Router) => {\n  app.use('/auth', route);\n  route.post('/signup', async (req, res) => {\n"
                                  "    const svc = Container.get(AuthService);\n    res.json(await svc.SignUp(req.body));\n  });\n};\n",
        "src/api/index.ts": "import { Router } from 'express';\nimport auth from './routes/auth';\nexport default () => {\n  const app = Router();\n  auth(app);\n  return app;\n};\n",
        "src/app.ts": "import express from 'express';\nimport config from './config';\nimport routes from './api';\nconst app = express();\napp.use(config.api.prefix, routes());\napp.listen(config.port);\n"})
    r = _reach(analyze(root)[3])
    # the prefix comes from the config object, the router from a factory, the model from the DI container
    assert r.get("POST /api/auth/signup") == {"User"}
