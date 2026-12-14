"""v0.10: ground-truth leftovers. Go query chains over several lines, nested preloads, SMTP mail, Skipper path
exceptions, knex query variables, Django signals and serializer.save()."""
import os
from code2design.pipeline import analyze
from helpers import by_route


def _write(root, files):
    for rel, text in files.items():
        p = os.path.join(root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as fh:
            fh.write(text)
    return str(root)


GO_MOD = "module example.com/app\n\ngo 1.21\n\nrequire (\n\tgithub.com/labstack/echo/v4 v4.11.0\n\tgithub.com/jinzhu/gorm v1.9.16\n)\n"


def test_go_chain_over_lines_nested_preload_and_smtp(tmp_path):
    root = _write(tmp_path, {
        "go.mod": GO_MOD,
        "main.go": 'package main\n\nimport (\n\t"net/http"\n\t"net/smtp"\n\n\t"github.com/jinzhu/gorm"\n\t_ "github.com/jinzhu/gorm/dialects/sqlite"\n\t"github.com/labstack/echo/v4"\n)\n\n'
                   'type User struct {\n\tgorm.Model\n\tName string\n}\n\ntype Comment struct {\n\tgorm.Model\n\tUser   User\n\tUserID uint\n}\n\n'
                   'type Article struct {\n\tgorm.Model\n\tComments []Comment\n}\n\nvar db *gorm.DB\n\n'
                   'func comments(c echo.Context) error {\n\tvar m Article\n\tdb.Where("slug = ?", c.Param("slug")).\n\t\tPreload("Comments").\n\t\tPreload("Comments.User").\n\t\tFirst(&m)\n\treturn c.JSON(http.StatusOK, m)\n}\n\n'
                   'func notify(c echo.Context) error {\n\treturn smtp.SendMail("mail:25", nil, "a@x", []string{"b@x"}, []byte("hi"))\n}\n\n'
                   'func main() {\n\tdb, _ = gorm.Open("sqlite3", "x.db")\n\te := echo.New()\n\te.GET("/articles/:slug/comments", comments)\n\te.POST("/notify", notify)\n\te.Logger.Fatal(e.Start(":8080"))\n}\n'})
    r = by_route(analyze(root)[3])
    reached = " ".join(r["GET /articles/{slug}/comments"][2]).lower()
    assert "article" in reached and "comment" in reached and "user" in reached
    assert any("SMTP" in x for x in r["POST /notify"][2])


def test_echo_skipper_path_exception_keeps_the_guard(tmp_path):
    root = _write(tmp_path, {
        "go.mod": "module example.com/app\n\ngo 1.21\n",
        "main.go": 'package main\n\nimport (\n\t"net/http"\n\n\techojwt "github.com/labstack/echo-jwt/v4"\n\t"github.com/labstack/echo/v4"\n)\n\n'
                   'func list(c echo.Context) error { return c.JSON(http.StatusOK, nil) }\n\n'
                   'func main() {\n\te := echo.New()\n\tapi := e.Group("/api")\n\tarticles := api.Group("/articles", echojwt.WithConfig(\n\t\techojwt.Config{\n\t\t\tSkipper: func(c echo.Context) bool {\n'
                   '\t\t\t\treturn c.Request().Method == "GET" && c.Path() != "/api/articles/feed"\n\t\t\t},\n\t\t\tSigningKey: []byte("secret"),\n\t\t},\n\t))\n'
                   '\tarticles.GET("", list)\n\tarticles.GET("/feed", list)\n\te.Logger.Fatal(e.Start(":8080"))\n}\n'})
    ir = analyze(root)[3]
    ctl = {c["id"]: c for c in ir["controls"]}
    cond = {f"{e['method']} {e['path']}": [bool(ctl[c].get("conditional")) for c in e["controls"]] for e in ir["entry_points"]}
    assert cond["GET /api/articles"] == [True]
    assert cond["GET /api/articles/feed"] == [False]


def test_knex_query_variable_extended_with_joins(tmp_path):
    root = _write(tmp_path, {
        "package.json": '{"dependencies": {"express": "4", "knex": "2", "pg": "8"}}',
        "db.js": "const knex = require('knex')\nmodule.exports = knex({ client: 'pg', connection: process.env.DATABASE_URL })\n",
        "app.js": "const express = require('express')\nconst db = require('./db')\nconst app = express()\n"
                  "app.get('/articles', async (req, res) => {\n  let q = db('articles').select('*').limit(10)\n"
                  "  q = q\n    .leftJoin('users', 'articles.author', 'users.id')\n    .leftJoin('followers', function () {\n      this.on('articles.author', '=', 'followers.user')\n    })\n"
                  "  res.json(await q)\n})\napp.listen(3000)\n"})
    ir = analyze(root)[3]
    reached = by_route(ir)["GET /articles"][2]
    assert {"articles", "users", "followers"} <= {x.split(":")[-1].strip() for x in reached}
    assert not [s for s in ir["stores"] if s["name"].endswith("*")]


def test_django_signal_receiver_and_serializer_save(tmp_path):
    root = _write(tmp_path, {
        "manage.py": "import django\n",
        "requirements.txt": "django\ndjangorestframework\n",
        "proj/settings.py": "DATABASES = {'default': {'ENGINE': 'django.db.backends.sqlite3'}}\nROOT_URLCONF = 'proj.urls'\n",
        "proj/urls.py": "from django.urls import path\nfrom app.views import RegisterView, TagList\nurlpatterns = [path('users', RegisterView.as_view()), path('tags', TagList.as_view())]\n",
        "app/__init__.py": "",
        "app/models.py": "from django.db import models\n\nclass User(models.Model):\n    name = models.CharField(max_length=10)\n\n"
                         "class Profile(models.Model):\n    user = models.OneToOneField(User, on_delete=models.CASCADE)\n\n"
                         "class Tag(models.Model):\n    tag = models.CharField(max_length=10)\n\nclass Article(models.Model):\n    title = models.CharField(max_length=10)\n",
        "app/signals.py": "from django.db.models.signals import post_save\nfrom django.dispatch import receiver\nfrom .models import User, Profile\n\n"
                          "@receiver(post_save, sender=User)\ndef make_profile(sender, instance, created, **kw):\n    if created:\n        Profile.objects.create(user=instance)\n",
        "app/serializers.py": "from rest_framework import serializers\nfrom .models import User, Tag\n\n"
                              "class RegisterSerializer(serializers.ModelSerializer):\n    class Meta:\n        model = User\n        fields = ('name',)\n\n"
                              "    def create(self, validated_data):\n        return User.objects.create_user(**validated_data)\n\n"
                              "class TagSerializer(serializers.ModelSerializer):\n    class Meta:\n        model = Tag\n        fields = ('tag',)\n",
        "app/views.py": "from rest_framework import generics\nfrom rest_framework.views import APIView\nfrom rest_framework.response import Response\n"
                        "from .models import Tag, Article\nfrom .serializers import RegisterSerializer, TagSerializer\n\n"
                        "class RegisterView(APIView):\n    serializer_class = RegisterSerializer\n\n    def post(self, request):\n"
                        "        serializer = self.serializer_class(data=request.data)\n        serializer.is_valid(raise_exception=True)\n        serializer.save()\n        return Response(serializer.data)\n\n"
                        "class ArticleFeed(generics.ListAPIView):\n    def get_queryset(self):\n        return Article.objects.all()\n\n"
                        "class TagList(generics.ListAPIView):\n    queryset = Tag.objects.all()\n    serializer_class = TagSerializer\n\n    def list(self, request):\n"
                        "        return Response(self.serializer_class(self.get_queryset(), many=True).data)\n"})
    r = by_route(analyze(root)[3])
    users = " ".join(r["POST /users"][2])
    assert "app_user" in users and "app_profile" in users          # the post_save receiver creates the profile
    tags = " ".join(r["GET /tags"][2])
    assert "app_tag" in tags and "app_article" not in tags         # get_queryset of a sibling view is not this view's
