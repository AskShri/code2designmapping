"""Round 5: code that runs for a route without being its handler joins the route's reach."""
from code2design.pipeline import analyze


def reaches(ir):
    names = {n["id"]: n["name"] for k in ("stores", "entities", "processes") for n in ir[k]}
    return {e["method"] + " " + e["path"]: sorted(names[x].split(": ")[-1] for x in e["reaches"] if x in names and x.startswith("store")) for e in ir["entry_points"]}


def test_express_hooks_param_loaders_guards_and_knex_joins(tmp_path):
    (tmp_path / "package.json").write_text('{"main": "server.js", "dependencies": {"express": "4", "knex": "3", "pg": "8"}}')
    (tmp_path / "server.js").write_text("""
const express = require('express')
const knex = require('knex')({ client: 'pg' })
const app = express()
const router = express.Router()
async function loadUser (req, res, next) { req.user = await knex('users').first(); next() }
async function requireAdmin (req, res, next) {
  const r = await knex('roles').where({ user: req.user.id })
  if (!r.length) return res.status(403).end()
  next()
}
async function bySlug (req, res, next, slug) { req.article = await knex('articles').leftJoin('tags', 'a', 'b').first(); next() }
app.use(loadUser)
router.param('slug', bySlug)
router.get('/articles/:slug', (req, res) => res.json(req.article))
router.get('/admin', requireAdmin, (req, res) => res.json({}))
router.get('/ping', (req, res) => res.json({}))
app.use('/api', router)
app.listen(3000)
""")
    r = reaches(analyze(str(tmp_path))[3])
    assert r["GET /api/articles/{slug}"] == ["articles", "tags", "users"]      # param loader, its join, and the app-level loader
    assert r["GET /api/admin"] == ["roles", "users"]                           # the guard's own query
    assert r["GET /api/ping"] == ["users"]


def test_gorm_preload_association_and_method_scoped_skipper(tmp_path):
    (tmp_path / "go.mod").write_text("module example.com/app\n\ngo 1.21\n\nrequire (\n\tgithub.com/labstack/echo/v4 v4.11.0\n\tgorm.io/gorm v1.25.0\n\tgorm.io/driver/sqlite v1.5.0\n)\n")
    (tmp_path / "main.go").write_text("""package main

import (
	"github.com/labstack/echo/v4"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

type Tag struct {
	gorm.Model
	Name string
}

type Article struct {
	gorm.Model
	Slug string
	Tags []Tag `gorm:"many2many:article_tags;"`
}

var db *gorm.DB

func getArticle(c echo.Context) error {
	var (
		a Article
	)
	db.Preload("Tags").
		First(&a)
	return c.JSON(200, a)
}

func main() {
	db, _ = gorm.Open(sqlite.Open("app.db"), &gorm.Config{})
	e := echo.New()
	e.GET("/articles/:slug", getArticle)
	e.Start(":8080")
}
""")
    r = reaches(analyze(str(tmp_path))[3])
    assert r["GET /articles/{slug}"] == ["Article", "Tag", "article_tags"]


def test_mybatis_include_fragments_joins_and_static_request_method(tmp_path):
    j = tmp_path / "src" / "main" / "java" / "app"
    j.mkdir(parents=True)
    (tmp_path / "src" / "main" / "resources" / "mapper").mkdir(parents=True)
    (tmp_path / "pom.xml").write_text("<project><dependencies><dependency><artifactId>spring-boot-starter-web</artifactId></dependency><dependency><artifactId>mybatis-spring-boot-starter</artifactId></dependency></dependencies></project>")
    (j / "ArticleReadService.java").write_text("package app;\nimport org.apache.ibatis.annotations.Mapper;\n@Mapper\npublic interface ArticleReadService {\n  Object findBySlug(String slug);\n}\n")
    (tmp_path / "src" / "main" / "resources" / "mapper" / "ArticleReadService.xml").write_text("""<mapper namespace="app.ArticleReadService">
  <sql id="selectArticle">select A.id from articles A left join users U on U.id = A.user_id</sql>
  <select id="findBySlug"><include refid="selectArticle"/> where A.slug = #{slug}</select>
</mapper>""")
    (j / "ArticleApi.java").write_text("""package app;
import static org.springframework.web.bind.annotation.RequestMethod.POST;
import org.springframework.web.bind.annotation.*;
@RestController
public class ArticleApi {
  private final ArticleReadService articles;
  public ArticleApi(ArticleReadService articles) { this.articles = articles; }
  @RequestMapping(path = "/articles/{slug}", method = POST)
  public Object get(@PathVariable("slug") String slug) { return articles.findBySlug(slug); }
}
""")
    r = reaches(analyze(str(tmp_path))[3])
    assert r == {"POST /articles/{slug}": ["articles", "users"]}


def test_aspnet_identity_api_and_forwarder_endpoints(tmp_path):
    (tmp_path / "App.csproj").write_text('<Project Sdk="Microsoft.NET.Sdk.Web"></Project>')
    (tmp_path / "Program.cs").write_text("""var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
var users = app.MapGroup("/users");
users.MapIdentityApi<AppUser>();
var todos = app.MapGroup("/todos");
todos.RequireAuthorization();
todos.MapForwarder("{*path}", "http://todoapi");
app.Run();
""")
    ir = analyze(str(tmp_path))[3]
    kinds = {c["id"]: c["kind"] for c in ir["controls"]}
    eps = {e["method"] + " " + e["path"]: {kinds[c] for c in e.get("controls", [])} for e in ir["entry_points"]}
    assert "POST /users/login" in eps and "authn" not in eps["POST /users/login"]
    assert "authn" in eps["GET /users/manage/info"]
    assert any(k.startswith("ANY /todos/") for k in eps)
    assert any("todoapi" in e["name"] for e in ir["entities"])
