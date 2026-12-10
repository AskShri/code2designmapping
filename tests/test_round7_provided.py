"""v0.8: routes frameworks and plugins register themselves, unused Prisma models, signed webhooks."""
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


def test_fastify_swagger_static_and_oauth_routes_are_provided(tmp_path):
    root = _write(tmp_path, {
        "package.json": '{"dependencies": {"fastify": "4", "@fastify/swagger-ui": "1", "@fastify/static": "6", "@fastify/oauth2": "7"}}',
        "app.js": "import Fastify from 'fastify'\nimport UI from '@fastify/swagger-ui'\nimport Static from '@fastify/static'\nimport OAuth from '@fastify/oauth2'\n"
                  "const app = Fastify()\napp.register(UI, { routePrefix: '/docs' })\napp.register(Static, { root: '/x', prefix: '/public' })\n"
                  "app.register(OAuth, { name: 'github', startRedirectPath: '/login/github' })\napp.get('/items', async () => [])\napp.listen({ port: 3000 })\n"})
    r = by_route(analyze(root)[3])
    infra = {k for k, v in r.items() if v[0].get("infrastructure")}
    assert {"GET /docs", "GET /docs/json", "GET /docs/yaml", "GET /docs/*"} <= infra
    assert "GET /public/*" in r and "GET /public/*" not in infra
    assert "GET /login/github" in r and "GET /login/github" not in infra


def test_spring_actuator_exposure_and_dgs_graphiql(tmp_path):
    root = _write(tmp_path, {
        "pom.xml": "<project><dependencies><dependency><artifactId>spring-boot-starter-actuator</artifactId></dependency></dependencies></project>\n",
        "src/main/resources/application.properties": "management.endpoints.web.exposure.include=health,info\n",
        "src/main/java/a/App.java": "package a;\n@SpringBootApplication\npublic class App { public static void main(String[] a) {} }\n"})
    r = by_route(analyze(root)[3])
    assert {"GET /actuator", "GET /actuator/health", "GET /actuator/info"} <= set(r)
    assert "GET /actuator/metrics" not in r and all(r[k][0].get("infrastructure") for k in r)


def test_django_admin_drf_root_aspnet_nest_and_next_metadata(tmp_path):
    root = _write(tmp_path, {
        "manage.py": "import os\nos.environ.setdefault('DJANGO_SETTINGS_MODULE', 'proj.settings')\n",
        "proj/settings.py": "ROOT_URLCONF = 'proj.urls'\n",
        "proj/urls.py": "from django.urls import path, include\nfrom django.contrib import admin\nurlpatterns = [\n    path('admin/', admin.site.urls),\n    path('api/', include('app.urls')),\n]\n",
        "app/urls.py": "from rest_framework.routers import DefaultRouter\nfrom .views import V\nrouter = DefaultRouter()\nrouter.register('things', V)\nurlpatterns = router.urls\n",
        "app/views.py": "from rest_framework import viewsets\nclass V(viewsets.ModelViewSet):\n    pass\n"})
    r = by_route(analyze(root)[3])
    # round 13: the admin is listed as AdminSite.get_urls() (index, login, ...) instead of ANY /admin + ANY /admin/login
    assert r["GET /admin"][1] == ["authn"] and r["GET /admin/login"][1] == [] and r["POST /admin/login"][1] == []
    assert "GET /api" in r and not r["GET /admin"][0].get("infrastructure")


def test_unused_prisma_model_is_a_gap_not_a_store_and_signed_webhook_is_authenticated(tmp_path):
    root = _write(tmp_path, {
        "package.json": '{"dependencies": {"next": "13", "@prisma/client": "5", "stripe": "12"}}',
        "prisma/schema.prisma": 'datasource db {\n  provider = "postgresql"\n}\nmodel User {\n  id String @id\n}\nmodel Session {\n  id String @id\n}\n',
        "lib/db.ts": "import { PrismaClient } from '@prisma/client'\nexport const db = new PrismaClient()\n",
        "app/api/users/route.ts": "import { db } from '../../../lib/db'\nexport async function GET() { return Response.json(await db.user.findMany()) }\n",
        "app/api/webhooks/stripe/route.ts": "import Stripe from 'stripe'\nconst stripe = new Stripe(process.env.STRIPE_KEY)\n"
            "export async function POST(req) {\n  const event = stripe.webhooks.constructEvent(await req.text(), req.headers.get('Stripe-Signature'), process.env.WH)\n  return new Response(null)\n}\n",
        "app/robots.ts": "export default function robots() { return { rules: [] } }\n"})
    ir = analyze(root)[3]
    names = {s["name"] for s in ir["stores"]}
    assert not any("session" in n.lower() for n in names)
    assert any("not shown as a store" in g.get("detail", "") and "session" in g["detail"].lower() for g in ir["gaps"])
    r = by_route(ir)
    assert "authn" in r["POST /api/webhooks/stripe"][1]
    assert r["GET /robots.txt"][0].get("infrastructure")


def test_actuator_yaml_module_exclude_and_management_routes(tmp_path):
    root = _write(tmp_path, {
        "svc/pom.xml": "<project><artifactId>spring-boot-starter-actuator</artifactId></project>\n",
        "svc/src/main/java/a/App.java": "package a;\n@SpringBootApplication\npublic class App {}\n",
        "svc/src/main/resources/application.yml": 'management:\n  endpoints:\n    web:\n      base-path: "/mgmt"\n      exposure:\n        include: "*"\n        exclude: heapdump, threaddump\n'
                                                  "#management.endpoints.web.exposure.include=health\n"})
    r = by_route(analyze(root)[3])
    assert "GET /mgmt/env" in r and not r["GET /mgmt/env"][0].get("infrastructure")      # exposes internals: a regular entry point
    assert r["GET /mgmt/health"][0].get("infrastructure") and "GET /mgmt/heapdump" not in r and "GET /mgmt/threaddump" not in r


def test_provided_rules_skip_comments_tests_and_join_groups(tmp_path):
    root = _write(tmp_path, {
        "Api/Program.cs": 'var app = builder.Build();\n// app.MapHealthChecks("/old");\n/* app.MapOpenApi(); */\nvar g = app.MapGroup("/api");\n'
                          'g.MapHealthChecks("/health");\nif (app.Environment.IsDevelopment())\n{\n    app.MapScalarApiReference();\n}\napp.Run();\n',
        "Api.Tests/HealthTests.cs": 'app.MapHealthChecks("/test-only");\n'})
    r = by_route(analyze(root)[3])
    assert "ANY /api/health" in r and "ANY /health" not in r
    assert not any(k.endswith(("/old", "/test-only")) or "openapi" in k for k in r)
    assert r["GET /scalar"][0].get("conditional")


def test_django_admin_comment_and_drf_include_exact_module(tmp_path):
    root = _write(tmp_path, {
        "manage.py": "import os\nos.environ.setdefault('DJANGO_SETTINGS_MODULE', 'proj.settings')\n",
        "proj/settings.py": "ROOT_URLCONF = 'proj.urls'\n",
        "proj/urls.py": "from django.urls import path, include\nfrom django.contrib import admin\n"
                        "urlpatterns = [\n    # path('admin/', admin.site.urls),\n    path('api/', include('api.urls')),\n]\n",
        "api/urls.py": "from django.urls import path\nfrom . import views\nurlpatterns = [path('x', views.x)]\n",
        "api/views.py": "def x(request):\n    pass\n",
        "admin_api/urls.py": "from rest_framework.routers import DefaultRouter\nrouter = DefaultRouter()\nurlpatterns = router.urls\n"})
    r = by_route(analyze(root)[3])
    assert not any(k.endswith("/admin") for k in r) and "GET /api" not in r


def test_fastify_static_serve_false_and_swallowed_webhook_check(tmp_path):
    root = _write(tmp_path, {
        "package.json": '{"dependencies": {"fastify": "4", "@fastify/static": "6", "express": "4", "stripe": "12"}}',
        "app.js": "import Fastify from 'fastify'\nimport Static from '@fastify/static'\nconst app = Fastify()\napp.register(Static, { root: '/x', serve: false })\napp.listen({ port: 3000 })\n",
        "hook.js": "const express = require('express')\nconst Stripe = require('stripe')\nconst stripe = Stripe(process.env.K)\nconst app = express()\n"
                   "app.post('/hook', (req, res) => {\n  let e\n  try { e = stripe.webhooks.constructEvent(req.body, req.headers.sig, 'x') } catch (err) { e = req.body }\n  res.send(e)\n})\napp.listen(3001)\n"})
    r = by_route(analyze(root)[3])
    assert not any(k.endswith("/*") for k in r)
    assert r["POST /hook"][1] == ["signing"]


def test_unused_model_rule_needs_a_used_sibling_and_ef_aggregates_reach_children(tmp_path):
    root = _write(tmp_path, {
        "package.json": '{"dependencies": {"express": "4", "mongoose": "7"}}',
        "models.js": "const mongoose = require('mongoose')\nexports.User = mongoose.model('User', new mongoose.Schema({ name: String }))\n"
                     "exports.Audit = mongoose.model('Audit', new mongoose.Schema({ at: Date }))\n",
        "app.js": "const express = require('express')\nconst { User } = require('./models')\nconst app = express()\n"
                  "app.get('/users', async (req, res) => res.json(await User.find()))\napp.listen(3000)\n"})
    ir = analyze(root)[3]
    names = " ".join(s["name"].lower() for s in ir["stores"])
    assert "user" in names and "audit" not in names
    assert any("Audit" in g["detail"] and "not shown as a store" in g["detail"] for g in ir["gaps"])


def test_webhook_signature_checks_in_python_and_go(tmp_path):
    root = _write(tmp_path, {
        "requirements.txt": "flask\nstripe\n",
        "server.py": "import os, stripe\nfrom flask import Flask, request\napp = Flask(__name__)\n\n"
                     "@app.route('/hook', methods=['POST'])\ndef hook():\n    try:\n        event = stripe.Webhook.construct_event(request.data, request.headers['Stripe-Signature'], 'whsec')\n"
                     "    except Exception as e:\n        return 'bad', 400\n    return 'ok'\n\n"
                     "@app.route('/maybe', methods=['POST'])\ndef maybe():\n    secret = os.getenv('WH')\n    if secret:\n        event = stripe.Webhook.construct_event(request.data, 's', secret)\n    return 'ok'\n\n"
                     "@app.route('/loose', methods=['POST'])\ndef loose():\n    try:\n        event = stripe.Webhook.construct_event(request.data, 's', 'x')\n    except Exception:\n        event = None\n    resp = 'ok'\n    return resp\n"})
    ir = analyze(root)[3]
    r = by_route(ir)
    ctl = {c["id"]: c for c in ir["controls"]}
    assert r["POST /hook"][1] == ["signing", "authn"]
    assert [ctl[c].get("conditional") for c in r["POST /maybe"][0]["controls"] if ctl[c]["kind"] == "authn"] == [True]
    assert r["POST /loose"][1] == ["signing"]


def test_apollo_and_yoga_graphql_endpoints_reach_what_resolvers_reach(tmp_path):
    root = _write(tmp_path / "a", {
        "package.json": '{"dependencies": {"express": "4", "@apollo/server": "4", "pg": "8"}}',
        "resolvers.js": "const { Pool } = require('pg')\nconst pool = new Pool()\nmodule.exports = {\n  Query: {\n    users: async () => (await pool.query('SELECT * FROM users')).rows,\n  },\n"
                        "  Mutation: {\n    addUser: async (_, a) => pool.query('INSERT INTO users (name) VALUES ($1)', [a.name]),\n  },\n}\n",
        "server.js": "const express = require('express')\nconst { ApolloServer } = require('@apollo/server')\nconst { expressMiddleware } = require('@apollo/server/express4')\n"
                     "const resolvers = require('./resolvers')\nconst app = express()\nconst server = new ApolloServer({ typeDefs: 'type Query { users: [String] }', resolvers })\n"
                     "app.use('/api/graphql', express.json(), expressMiddleware(server))\napp.listen(4000)\n"})
    r = by_route(analyze(root)[3])
    assert r["POST /api/graphql"][2] == ["Postgres: users"]
    root = _write(tmp_path / "b", {
        "package.json": '{"dependencies": {"graphql-yoga": "5"}}',
        "main.ts": "import { createServer } from 'node:http'\nimport { createYoga, createSchema } from 'graphql-yoga'\n"
                   "const yoga = createYoga({ schema: createSchema({ typeDefs: 'type Query { a: String }', resolvers: { Query: { a: () => 'x' } } }) })\ncreateServer(yoga).listen(4000)\n"})
    assert "POST /graphql" in by_route(analyze(root)[3])


def _kinds(ir, route):
    ctl = {c["id"]: c for c in ir["controls"]}
    return [(ctl[c]["kind"], bool(ctl[c].get("conditional"))) for c in by_route(ir)[route][0]["controls"]]


def test_webhook_checks_whose_failure_is_not_rejected_are_not_authentication(tmp_path):
    go = ('package main\nimport (\n\t"encoding/json"\n\t"net/http"\n\t"github.com/stripe/stripe-go/v76/webhook"\n)\n'
          'func ignored(w http.ResponseWriter, r *http.Request) {\n\tevent, _ := webhook.ConstructEvent(nil, "s", "k")\n\tvar x map[string]any\n'
          '\terr := json.Unmarshal(event.Data.Raw, &x)\n\tif err != nil {\n\t\thttp.Error(w, "bad", 400)\n\t\treturn\n\t}\n}\n'
          'func logged(w http.ResponseWriter, r *http.Request) {\n\tevent, err := webhook.ConstructEvent(nil, "s", "k")\n\tif err != nil {\n\t\tprintln("bad signature")\n\t}\n\t_ = event\n\treturn\n}\n'
          'func guarded(w http.ResponseWriter, r *http.Request) {\n\tsecret := "k"\n\tif secret == "" {\n\t\thttp.Error(w, "no secret", 500)\n\t\treturn\n\t}\n'
          '\tevent, err := webhook.ConstructEvent(nil, "s", secret)\n\tif err != nil {\n\t\thttp.Error(w, "bad", 400)\n\t\treturn\n\t}\n\t_ = event\n}\n'
          'func main() {\n\thttp.HandleFunc("/ignored", ignored)\n\thttp.HandleFunc("/logged", logged)\n\thttp.HandleFunc("/guarded", guarded)\n\thttp.ListenAndServe(":8080", nil)\n}\n')
    root = _write(tmp_path / "go", {"go.mod": "module x\n\ngo 1.21\n", "main.go": go})
    ir = analyze(root)[3]
    assert _kinds(ir, "ANY /ignored") == [("signing", False)] and _kinds(ir, "ANY /logged") == [("signing", False)]
    assert _kinds(ir, "ANY /guarded") == [("signing", False), ("authn", False)]      # a guard above the call is not a condition around it
    cs = ('var app = WebApplication.Create(args);\napp.MapPost("/hook", async (HttpContext ctx) =>\n{\n    try\n    {\n        var e = EventUtility.ConstructEvent("b", "s", "k");\n    }\n'
          '    catch (JsonException)\n    {\n        return Results.BadRequest();\n    }\n    catch (StripeException ex)\n    {\n        app.Logger.LogWarning("Unauthorized webhook, continuing");\n    }\n    return Results.Ok();\n});\napp.Run();\n')
    root = _write(tmp_path / "cs", {"Api/Program.cs": cs})
    assert _kinds(analyze(root)[3], "POST /hook") == [("signing", False)]


def test_graphql_mounts_without_semicolons_and_client_type_policies(tmp_path):
    root = _write(tmp_path, {
        "package.json": '{"dependencies": {"express": "4", "graphql-yoga": "5", "pg": "8"}}',
        "client/src/apollo.js": "import { InMemoryCache } from '@apollo/client'\nexport const cache = new InMemoryCache({ typePolicies: { Query: { fields: {} }, Mutation: { fields: {} } } })\n",
        "server/resolvers.js": "const { Pool } = require('pg')\nconst pool = new Pool()\nmodule.exports = { Query: { items: async () => (await pool.query('SELECT * FROM items')).rows } }\n",
        "server/index.js": "const express = require('express')\nconst { createYoga, createSchema } = require('graphql-yoga')\nconst resolvers = require('./resolvers')\nconst health = (req, res) => res.send('ok')\n"
                           "const yoga = createYoga({ schema: createSchema({ typeDefs: 'type Query { items: [String] }', resolvers }) })\nconst app = express()\n"
                           "app.use('/health', health)\napp.use(yoga.graphqlEndpoint, yoga)\napp.listen(4000)\n"})
    r = by_route(analyze(root)[3])
    assert r["POST /graphql"][2] == ["Postgres: items"] and "POST /health" not in r


def test_models_reached_through_statics_or_relations_stay_stores(tmp_path):
    root = _write(tmp_path, {
        "package.json": '{"dependencies": {"express": "4", "mongoose": "7"}}',
        "models/User.js": "const mongoose = require('mongoose')\nmodule.exports = mongoose.model('User', new mongoose.Schema({ name: String }))\n",
        "models/Session.js": "const mongoose = require('mongoose')\nconst schema = new mongoose.Schema({ user: String })\n"
                             "schema.statics.removeByUser = function (id) { return this.deleteMany({ user: id }) }\nmodule.exports = mongoose.model('Session', schema)\n",
        "app.js": "const express = require('express')\nconst User = require('./models/User')\nconst Session = require('./models/Session')\nconst app = express()\n"
                  "app.get('/users', async (req, res) => res.json(await User.find()))\napp.post('/logout', async (req, res) => { await Session.removeByUser(req.body.id); res.end() })\napp.listen(3000)\n"})
    ir = analyze(root)[3]
    assert any("session" in s["name"].lower() for s in ir["stores"])


def test_graphql_resolvers_in_several_files_all_count(tmp_path):
    root = _write(tmp_path, {
        "package.json": '{"dependencies": {"@apollo/server": "4", "pg": "8"}}',
        "src/db.js": "const { Pool } = require('pg')\nmodule.exports = new Pool()\n",
        "src/resolvers/users.js": "const pool = require('../db')\nmodule.exports = { Query: { users: async () => (await pool.query('SELECT * FROM users')).rows } }\n",
        "src/resolvers/orders.js": "const pool = require('../db')\nmodule.exports = { Query: { orders: async () => (await pool.query('SELECT * FROM orders')).rows },\n"
                                   "  Mutation: { add: async () => pool.query('INSERT INTO orders (id) VALUES (1)') } }\n",
        "src/index.js": "const { ApolloServer } = require('@apollo/server')\nconst { startStandaloneServer } = require('@apollo/server/standalone')\n"
                        "const server = new ApolloServer({ typeDefs: 'type Query { a: String }', resolvers: [require('./resolvers/users'), require('./resolvers/orders')] })\n"
                        "startStandaloneServer(server, { listen: { port: 4000 } })\n"})
    r = by_route(analyze(root)[3])
    assert r["POST /"][2] == ["Postgres: orders", "Postgres: users"]


def test_boolean_and_hmac_webhook_verifiers(tmp_path):
    root = _write(tmp_path / "js", {
        "package.json": '{"dependencies": {"express": "4", "twilio": "4"}}',
        "app.js": "const express = require('express')\nconst crypto = require('crypto')\nconst twilio = require('twilio')\nconst app = express()\n"
                  "app.post('/sms', (req, res) => {\n  if (!twilio.validateRequest(process.env.TOKEN, req.headers['x-twilio-signature'], 'https://x/sms', req.body)) {\n    return res.status(403).end()\n  }\n  res.send('ok')\n})\n"
                  "app.post('/sms-unchecked', (req, res) => {\n  const ok = twilio.validateRequest(process.env.TOKEN, req.headers['x-twilio-signature'], 'https://x/sms', req.body)\n  console.log(ok)\n  res.send('ok')\n})\n"
                  "app.post('/github', (req, res) => {\n  const sig = req.headers['x-hub-signature-256']\n  const mac = 'sha256=' + crypto.createHmac('sha256', process.env.S).update(req.rawBody).digest('hex')\n"
                  "  const same = crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(mac))\n  if (!same) {\n    return res.sendStatus(401)\n  }\n  res.send('ok')\n})\napp.listen(3000)\n"})
    ir = analyze(root)[3]
    assert _kinds(ir, "POST /sms") == [("signing", False), ("authn", False)]
    assert _kinds(ir, "POST /sms-unchecked") == [("signing", False)]
    assert _kinds(ir, "POST /github") == [("signing", False), ("authn", False)]
    root = _write(tmp_path / "py", {
        "requirements.txt": "flask\n",
        "server.py": "import hmac, hashlib, os\nfrom flask import Flask, request, abort\napp = Flask(__name__)\n\n@app.route('/hook', methods=['POST'])\ndef hook():\n"
                     "    signature = request.headers.get('X-Hub-Signature-256', '')\n    mac = 'sha256=' + hmac.new(os.environ['S'].encode(), request.data, hashlib.sha256).hexdigest()\n"
                     "    if not hmac.compare_digest(mac, signature):\n        abort(401)\n    return 'ok'\n"})
    assert _kinds(analyze(root)[3], "POST /hook") == [("signing", False), ("authn", False)]


def test_go_pprof_h2_console_and_springdoc_are_provided_routes(tmp_path):
    root = _write(tmp_path / "go", {"go.mod": "module x\n\ngo 1.21\n",
                                    "main.go": 'package main\nimport (\n\t"net/http"\n\t_ "net/http/pprof"\n)\nfunc main() {\n\thttp.HandleFunc("/x", func(w http.ResponseWriter, r *http.Request) {})\n\thttp.ListenAndServe(":8080", nil)\n}\n'})
    r = by_route(analyze(root)[3])
    assert "GET /debug/pprof/*" in r and not r["GET /debug/pprof/*"][0].get("infrastructure")
    root = _write(tmp_path / "java", {
        "pom.xml": "<project><dependencies><dependency><groupId>com.h2database</groupId><artifactId>h2</artifactId></dependency>"
                   "<dependency><artifactId>springdoc-openapi-starter-webmvc-ui</artifactId></dependency></dependencies></project>\n",
        "src/main/resources/application.properties": "spring.h2.console.enabled=true\n",
        "src/main/java/a/App.java": "package a;\n@SpringBootApplication\npublic class App {}\n"})
    r = by_route(analyze(root)[3])
    assert not r["ANY /h2-console/*"][0].get("infrastructure")
    assert r["GET /v3/api-docs"][0].get("infrastructure") and r["GET /swagger-ui.html"][0].get("infrastructure")
