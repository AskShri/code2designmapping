"""Round 11: the points the v0.10 review left open."""
import os
from code2design.pipeline import analyze


def _write(root, files):
    for rel, text in files.items():
        p = os.path.join(root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as fh:
            fh.write(text)
    return str(root)


def _eps(ir):
    ctl = {c["id"]: c for c in ir["controls"]}
    return {f"{e['method']} {e['path']}": (e, [ctl[c]["kind"] for c in e["controls"]]) for e in ir["entry_points"]}


def test_twilio_express_middleware_is_authentication(tmp_path):
    root = _write(tmp_path, {
        "package.json": '{"dependencies": {"express": "4", "twilio": "4"}}',
        "app.js": "const express = require('express')\nconst twilio = require('twilio')\nconst app = express()\n"
                  "app.post('/sms', twilio.webhook(), (req, res) => { res.send('ok') })\n"
                  "app.post('/open', twilio.webhook({ validate: false }), (req, res) => { res.send('ok') })\napp.listen(3000)\n"})
    r = _eps(analyze(root)[3])
    assert r["POST /sms"][1] == ["authn"] and r["POST /open"][1] == []


def test_spring_context_path_devtools_h2_groups_and_one_line_mappings(tmp_path):
    root = _write(tmp_path, {
        "build.gradle": "dependencies {\n  implementation 'org.springframework.boot:spring-boot-starter-web'\n  implementation 'org.springdoc:springdoc-openapi-starter-webmvc-ui:2.3.0'\n"
                        "  developmentOnly 'org.springframework.boot:spring-boot-devtools'\n  runtimeOnly 'com.h2database:h2'\n}\n",
        "src/main/resources/application.properties": "server.servlet.context-path=/app\n",
        "src/main/java/a/App.java": "package a;\nimport org.springframework.boot.autoconfigure.SpringBootApplication;\nimport org.springframework.web.bind.annotation.*;\n"
                                    "import org.springdoc.core.models.GroupedOpenApi;\n@SpringBootApplication\n@RestController\npublic class App {\n"
                                    '  @GetMapping("/x") public String x() { return "x"; }\n'
                                    '  @Bean GroupedOpenApi pub() { return GroupedOpenApi.builder().group("public").build(); }\n}\n'})
    r = _eps(analyze(root)[3])
    assert "GET /app/x" in r                                           # annotation and method on one line, under the context path
    assert r["ANY /app/h2-console/*"][0].get("conditional") is True    # on only while devtools is on the classpath
    assert {"GET /app/v3/api-docs", "GET /app/v3/api-docs.yaml", "GET /app/v3/api-docs/{group}", "GET /app/swagger-ui.html"} <= set(r)


def test_gin_pprof_under_a_group(tmp_path):
    root = _write(tmp_path, {
        "go.mod": "module example.com/app\n\ngo 1.21\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.0\n\tgithub.com/gin-contrib/pprof v1.5.0\n)\n",
        "main.go": 'package main\n\nimport (\n\t"github.com/gin-contrib/pprof"\n\t"github.com/gin-gonic/gin"\n)\n\nfunc main() {\n\tr := gin.Default()\n\tadmin := r.Group("/admin")\n'
                   '\tpprof.RouteRegister(admin, "pprof")\n\tr.GET("/x", func(c *gin.Context) {})\n\tr.Run()\n}\n'})
    assert "GET /admin/pprof/*" in _eps(analyze(root)[3])
