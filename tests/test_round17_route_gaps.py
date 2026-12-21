"""Round 17: the model says where routes may be missing (route-like code that produced no entry point, a controller
with no route found) or shown under the wrong path (a prefix the tool could not resolve). Each sign with a near miss."""
import json
import os
import jsonschema
from code2design.pipeline import analyze
from code2design import diff as D

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _tree(root, files):
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return str(root)


def run(root, files):
    idx, facts, cg, ir = analyze(_tree(root, files))
    unseen = [(g["path"], g["detail"]) for g in ir["gaps"] if g["kind"] == "unrecognised_route"]
    paths = {f"{e['method']} {e['path']}": e.get("path_gap", "") for e in ir["entry_points"]}
    return unseen, paths, ir


ROUTING_CONTROLLERS = {
    "package.json": '{"dependencies":{"routing-controllers":"0.9","express":"4","axios":"1"}}',
    "src/UserController.ts": "import { JsonController, Get, Post, Param, Body } from 'routing-controllers';\n\n@JsonController('/users')\n"
                             "export class UserController {\n  @Get()\n  all() { return []; }\n\n  @Get('/:id')\n  one(@Param('id') id: string) { return id; }\n\n"
                             "  @Post()\n  create(@Body() b: any) { return b; }\n}\n",
    "src/client.ts": "import axios from 'axios';\nexport const load = () => axios.get('/users');\n",
}


def test_route_like_declarations_with_no_entry_point_are_reported(tmp_path):
    unseen, _paths, _ir = run(tmp_path / "a", ROUTING_CONTROLLERS)
    assert [p for p, _d in unseen] == ["src/UserController.ts"]                  # one gap per file; not the client call
    assert "3 route-like declaration(s)" in unseen[0][1] and "GET /users/:id" in unseen[0][1]


def test_near_miss_recognised_express_routes_raise_nothing(tmp_path):
    unseen, _paths, _ir = run(tmp_path / "b", {
        "package.json": '{"dependencies":{"express":"4"}}',
        "app.js": "const express = require('express');\nconst app = express();\nconst router = express.Router();\n"
                  "router.get('/users', (req, res) => res.json([]));\napp.use('/api', router);\napp.listen(3000);\n"})
    assert unseen == []


SPRING = {
    "pom.xml": "<project><dependencies><dependency><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>",
    "src/main/java/a/OwnerController.java": "package a;\nimport org.springframework.web.bind.annotation.*;\n\n@RestController\n@RequestMapping(\"/api\")\n"
                                            "public class OwnerController implements OwnersApi {\n  public String listOwners() { return \"\"; }\n}\n",
    "src/main/java/a/PetController.java": "package a;\nimport org.springframework.web.bind.annotation.*;\n\n@RestController\n@RequestMapping(\"/pets\")\n"
                                          "public class PetController {\n  @GetMapping(\"/{id}\")\n  public String get(@PathVariable String id) { return id; }\n}\n",
}


def test_controller_with_no_route_found_is_reported(tmp_path):
    unseen, paths, _ir = run(tmp_path / "c", SPRING)
    assert [p for p, _d in unseen] == ["src/main/java/a/OwnerController.java"]     # its routes live on a generated interface
    assert "controller class for /api" in unseen[0][1]
    assert "GET /pets/{id}" in paths                                              # near miss: the class-level mapping of a found controller is no route


FASTAPI = {
    "requirements.txt": "fastapi\n", "app/__init__.py": "", "app/config.py": "import os\nAPI = os.environ['API_PREFIX']\n",
    "app/routes.py": "from fastapi import APIRouter\nrouter = APIRouter()\n\n@router.get('/items')\ndef items():\n    return []\n",
    "app/main.py": "from fastapi import FastAPI\nfrom app import config\nfrom app.routes import router\napp = FastAPI()\napp.include_router(router, prefix=config.API)\n",
}


def test_prefix_from_a_value_the_tool_cannot_resolve_marks_the_paths_under_it(tmp_path):
    _unseen, paths, ir = run(tmp_path / "d", FASTAPI)
    assert paths["GET /items"].startswith("the route prefix set at app/main.py:5")
    assert paths["GET /docs"] == ""                                               # the library's own pages are not under it
    assert any(g["kind"] == "unresolved" and "not a literal" in g["detail"] for g in ir["gaps"])


def test_near_miss_literal_prefix(tmp_path):
    files = dict(FASTAPI)
    files["app/main.py"] = FASTAPI["app/main.py"].replace("prefix=config.API", "prefix='/api'")
    _unseen, paths, _ir = run(tmp_path / "e", files)
    assert paths["GET /api/items"] == ""


def test_global_prefix_from_a_value_marks_every_route(tmp_path):
    nest = {
        "package.json": '{"dependencies":{"@nestjs/core":"10","@nestjs/common":"10"}}',
        "src/main.ts": "import { NestFactory } from '@nestjs/core';\nimport { AppModule } from './app.module';\nasync function bootstrap() {\n"
                       "  const app = await NestFactory.create(AppModule);\n  app.setGlobalPrefix(process.argv[2]);\n  await app.listen(3000);\n}\nbootstrap();\n",
        "src/app.module.ts": "import { Module } from '@nestjs/common';\nimport { CatsController } from './cats.controller';\n"
                             "@Module({ controllers: [CatsController] })\nexport class AppModule {}\n",
        "src/cats.controller.ts": "import { Controller, Get } from '@nestjs/common';\n@Controller('cats')\nexport class CatsController {\n  @Get()\n  findAll() { return []; }\n}\n"}
    _unseen, paths, _ir = run(tmp_path / "f", nest)
    assert paths["GET /cats"].startswith("the route prefix set at src/main.ts:5")
    nest["src/main.ts"] = nest["src/main.ts"].replace("process.argv[2]", "'api'")
    _unseen, paths, _ir = run(tmp_path / "g", nest)                              # near miss: a literal prefix
    assert paths == {"GET /api/cats": ""}


def test_schema_report_and_pr_comment(tmp_path):
    _unseen, _paths, ir = run(tmp_path / "h", ROUTING_CONTROLLERS)
    jsonschema.validate(json.loads(json.dumps(ir)), json.load(open(os.path.join(ROOT, "schema", "dfd-ir.schema.json"))))
    q = "\n".join(D.questions({}, ir))
    assert "[attack surface] Routes may be missing from this model: at src/UserController.ts" in q
    assert not any("Routes may be missing" in x for x in D.questions(ir, ir))
    _u, _p, ir2 = run(tmp_path / "i", FASTAPI)
    jsonschema.validate(json.loads(json.dumps(ir2)), json.load(open(os.path.join(ROOT, "schema", "dfd-ir.schema.json"))))
    assert any("may lack a prefix" in x for x in D.questions({}, ir2))
    import subprocess, sys
    out = tmp_path / "out"
    subprocess.run([sys.executable, "-m", "code2design", "analyze", str(tmp_path / "i"), "--out", str(out), "--force"], check=True, cwd=ROOT, capture_output=True)
    report = (out / "report.md").read_text()
    assert "### Routes that may be missing or shown under the wrong path" in report and "(path may lack a prefix)" in report
