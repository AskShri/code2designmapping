"""Round-4 JavaScript / TypeScript findings (detectors/js.py, detectors/nest.py).

Each test names the finding it guards. Fixtures live in tests/fixtures4/js/<name>/.
"""
import functools
import os

import pytest
from conftest import ROOT
from helpers import by_route
from code2design.pipeline import analyze

FX = os.path.join(ROOT, "tests", "fixtures4", "js")


@functools.lru_cache(maxsize=None)
def run(name):
    return analyze(os.path.join(FX, name))


def routes(name):
    return by_route(run(name)[3])


def facts(name, kind):
    return run(name)[1].by_kind(kind)


def unauth(name):
    return {w["name"] for w in run(name)[3]["weaknesses"] if w["name"].startswith("no authentication control detected on ")}


def ctl_names(name, route):
    ir = run(name)[3]
    ctl = {c["id"]: c for c in ir["controls"]}
    return sorted(f"{ctl[c]['kind']}:{ctl[c]['name']}" for c in by_route(ir)[route][0]["controls"])


def gaps(name, kind="unresolved"):
    return [g for g in run(name)[3]["gaps"] if g.get("kind") == kind]


# ---------------------------------------------------------------- routing order and middleware (js-ts#0, consistency#1, js-ts#15)
def test_js_ts_0_middleware_before_router_and_chain_order():
    assert routes("express_trailing_mw")["GET /early/list"][1] == ["authn"]
    r = routes("express_chain_order")
    assert r["GET /c/private"][1] == ["authn"] and r["GET /c/public"][1] == []


def test_js_ts_0_all_wildcard_is_pass_through_middleware():
    r = routes("express_all_passthrough")
    assert set(r) == {"GET /admin/stats", "GET /api/me", "GET /health", "GET /home"}     # no phantom ANY * / ANY /api/*
    assert r["GET /admin/stats"][1] == ["authz"] and r["GET /api/me"][1] == ["authn"] and r["GET /home"][1] == ["authn"]
    assert r["GET /health"][1] == []
    assert not unauth("express_all_passthrough") - {"no authentication control detected on GET /health"}


def test_js_ts_0_use_wildcard_path_scopes_to_prefix():
    r = routes("express_use_wildcard")
    assert r["GET /api/me"][1] == ["authn"] and r["GET /home"][1] == ["authn"] and r["GET /health"][1] == []


def test_js_ts_0_all_with_terminal_handler_keeps_its_route_controls(tmp_path):
    (tmp_path / "package.json").write_text('{"name": "x", "dependencies": {"express": "4"}}')
    (tmp_path / "app.js").write_text("const express = require('express');\nconst app = express();\n"
                                     "function requireAuth(req, res, next) { if (!req.user) return res.sendStatus(401); next(); }\n"
                                     "function legacy(req, res) { res.send('x'); }\napp.all('/api/*', requireAuth, legacy);\n"
                                     "app.all('/v2/*', [requireAuth], (req, res) => res.send('y'));\napp.listen(1);\n")
    r = by_route(analyze(str(tmp_path))[3])
    assert r["ANY /api/*"][1] == ["authn"] and r["ANY /v2/*"][1] == ["authn"]


def test_js_ts_0_hono_wildcard_use_scopes_to_prefix(tmp_path):
    (tmp_path / "package.json").write_text('{"name": "x", "dependencies": {"hono": "4"}}')
    (tmp_path / "app.ts").write_text("import { Hono } from 'hono';\nimport { jwt } from 'hono/jwt';\nconst app = new Hono();\n"
                                     "app.use('/api/*', jwt({ secret: 'x' }));\napp.get('/api/me', (c) => c.json({}));\napp.get('/health', (c) => c.text('ok'));\nexport default app;\n")
    r = by_route(analyze(str(tmp_path))[3])
    assert r["GET /api/me"][1] == ["authn"] and r["GET /health"][1] == []


def test_js_ts_0_facts_carry_source_order_within_one_call():
    """`app.use('/late', lateRouter, requireAuth)`: the mount and the control share a line; their `order`
    (line, column) says the router comes first. Routing must compare it (routing.py, see the report)."""
    mounts = {m["child_file"]: m for m in facts("express_trailing_mw", "router_mount")}
    ctl = [c for c in facts("express_trailing_mw", "control") if c.get("path_prefix") == "/late"]
    assert ctl and tuple(ctl[0]["order"]) > tuple(mounts["src/routes/late.js"]["order"])
    early = [c for c in facts("express_trailing_mw", "control") if c.get("path_prefix") == "/early"]
    assert tuple(early[0]["order"]) < tuple(mounts["src/routes/early.js"]["order"])


def test_js_ts_0_trailing_middleware_on_same_line_does_not_guard_router():
    assert routes("express_trailing_mw")["GET /late/list"][1] == []
    assert routes("mount_mw_order")["GET /open/b"][1] == []


def test_consistency_1_multiline_order_chain_and_comment_argument():
    r = routes("mount_mw_order")
    assert r["GET /guarded/a"][1] == ["authn"]
    assert r["GET /late/c"][1] == []                       # router argument line before the middleware's
    assert r["GET /chain/before"][1] == [] and r["GET /chain/after"][1] == ["authn"]
    assert "no authentication control detected on GET /late/c" in unauth("mount_mw_order")
    assert run("use_comment_arg")[3]["controls"] == []     # `// TODO: add authentication here` is not an argument
    assert "no authentication control detected on GET /api/b" in unauth("use_comment_arg")


def test_js_ts_15_chain_links_use_their_own_line_and_array_paths():
    eps = {(e["method"], e["path"]): e for e in facts("chain_lines", "entry_point")}
    assert eps[("GET", "/r")]["evidence"][0]["start_line"] == 7 and eps[("POST", "/r")]["evidence"][0]["start_line"] == 8
    assert eps[("GET", "/public")]["evidence"][0]["start_line"] == 5 and eps[("GET", "/me")]["evidence"][0]["start_line"] == 7
    r = routes("chain_lines")
    assert r["GET /items/public"][1] == [] and r["GET /items/me"][1] == ["authn"]
    assert {"GET /a", "GET /b"} <= set(r)
    assert r["GET /admin/panel"][1] == ["authn"] and r["GET /open"][1] == []
    assert "no authentication control detected on GET /open" in unauth("chain_lines")


# ---------------------------------------------------------------- mount or middleware (js-ts#1, coverage-real#1)
def test_js_ts_1_middleware_files_are_not_router_mounts():
    r = routes("mw_not_router")
    for p in ("GET /a/x", "GET /b/x", "GET /c/x", "GET /d/x"):
        assert r[p][1] == ["authn"], p
    assert r["GET /health"][1] == []
    assert r["POST /api/auth/login"][1] == [] and r["GET /api/users"][1] == []     # real routers stay mounts
    assert not [m for m in facts("mw_not_router", "router_mount") if m["child_file"].startswith("src/middleware/")]
    w = unauth("mw_not_router")
    assert {"no authentication control detected on POST /api/auth/login", "no authentication control detected on GET /api/users"} <= w
    assert not [x for x in w if x.endswith(("/a/x", "/b/x", "/c/x", "/d/x"))]


def test_js_ts_1_soft_auth_middleware_is_not_a_control():
    r = routes("soft_auth")
    assert r["DELETE /product/{id}"][1] == []
    assert "no authentication control detected on DELETE /product/{id}" in unauth("soft_auth")
    assert any("never rejects a request" in g["detail"] for g in gaps("soft_auth"))


def test_coverage_real_1_app_settings_read_is_not_a_route():
    c = [f for f in facts("app_get_auth", "control") if f["name"] == "isAuth"]
    assert c and c[0]["control_kind"] == "authn" and c[0]["scope"] == "router" and c[0]["router"] == "app"
    assert not [m for m in facts("app_get_auth", "router_mount") if m["child_file"] == "middleware/is-auth.js"]
    assert routes("app_get_auth")["GET /orders"][1] == ["authn"]
    from code2design.detectors.js import ROUTER_FILE_RX
    assert not ROUTER_FILE_RX.search('req.app.get("jwtSecret")') and not ROUTER_FILE_RX.search('app.get("env")')
    assert ROUTER_FILE_RX.search('app.get("/x", h)') and ROUTER_FILE_RX.search("router.post('/a', h)") and ROUTER_FILE_RX.search("app.get('*', h)")


# ---------------------------------------------------------------- dropped registrations (robustness#1)
def test_robustness_1_factory_handlers_arrays_constants_and_gaps():
    r = routes("express_factory")
    assert {"POST /rest/user/login", "GET /rest/products/search", "GET /rest/admin/config", "GET /rest/profile", "GET /api/Users",
            "GET /.well-known/security.txt", "GET /security.txt", "GET /api/v1/users", "GET /plain", "GET /health"} <= set(r)
    assert r["POST /rest/user/login"][2] == ["Postgres: users"]
    assert r["GET /rest/products/search"][2] == ["Postgres: products"]
    assert r["GET /rest/profile"][2] == ["Postgres: profiles"]
    assert r["GET /rest/admin/config"][1] == ["authz"] and r["GET /api/Users"][1] == ["authz"]
    assert any("registers only middleware" in g["detail"] for g in gaps("express_factory"))


# ---------------------------------------------------------------- clients are not routes, outbound targets (js-ts#5, js-ts#6, synthesis#4)
def test_js_ts_5_client_calls_inside_handlers_are_not_routes():
    r = routes("client_not_route")
    assert set(r) == {"POST /orders", "POST /refunds"}
    assert not [f for f in facts("client_not_route", "router") if f["local"] == "api"]
    assert r["POST /orders"][2] == ["Service at $BACKEND_URL"]
    assert [f for f in facts("client_not_route", "outbound_call") if f["file"] == "src/app.js" and f["host"] == "env:BACKEND_URL"]


@pytest.mark.parametrize("name,expected", [("client_v7_param", "POST /v1/orders"), ("client_v10_ts_controller", "POST /orders")])
def test_js_ts_5_injected_clients_are_not_routes(name, expected):
    # round 14 (javascript-diff-6): buildRoutes(client) is a router factory called with an argument, mounted at /v1
    assert set(routes(name)) == {expected}


def test_js_ts_5_routes_on_a_server_parameter_are_kept():
    assert set(routes("client_v12_legit_param_server")) == {"POST /echo", "GET /ping"}


def test_js_ts_6_axios_instances_base_url_and_constants():
    r = routes("axios_base")
    assert r["POST /pay"][2] == ["payments.example.com"]
    assert r["GET /geo"][2] == ["Service at $GEO_API_URL"]
    assert r["POST /invoices"][2] == ["billing.example.com"] and r["GET /invoices/{id}"][2] == ["billing.example.com"]
    assert r["GET /gh/{u}"][2] == ["api.github.com"] and r["GET /weather"][2] == ["api.weather.example.com"]
    assert r["GET /books"][2] == ["books.example.com"] and r["GET /stocks"][2] == ["stocks.example.com"]
    assert r["GET /static-asset"][2] == []
    calls = facts("axios_base", "outbound_call")
    assert not [c for c in calls if c["host"].startswith("variable:")]
    assert {c["package"] for c in calls if c["operation"] in ("get", "post")} == {"axios"}


def test_js_ts_6_relative_base_url_stays_same_origin(tmp_path):
    (tmp_path / "package.json").write_text('{"name": "x", "dependencies": {"express": "4", "axios": "1"}}')
    (tmp_path / "app.js").write_text('const express = require("express");\nconst axios = require("axios");\nconst rel = axios.create({ baseURL: "/v1" });\n'
                                     'const app = express();\napp.get("/y", async (req, res) => { await rel.get("/y"); res.end(); });\napp.listen(3000);\n')
    idx, f, cg, ir = analyze(str(tmp_path))
    assert not [c for c in f.by_kind("outbound_call") if c["operation"] == "get"]
    assert not [g for g in ir["gaps"] if g.get("kind") == "unresolved"]


def test_synthesis_4_url_variable_resolves_in_its_own_scope():
    r = routes("url_scope")
    assert r["GET /weather"][2] == ["api.weather.example.com"]
    assert r["GET /news"][2] == ["api.news.example.org"]
    assert r["GET /books"][2] == ["books.example.net"]
    assert not set(r["GET /proxy"][2]) & {"api.weather.example.com", "api.news.example.org", "books.example.net"}
    by_line = {c["evidence"][0]["start_line"]: c["host"] for c in facts("url_scope", "outbound_call")}
    assert by_line[5].startswith("variable:") and by_line[9] == "api.weather.example.com" and by_line[14] == "api.news.example.org" and by_line[19] == "books.example.net"


def test_synthesis_13_stripe_webhook_verification_is_a_signing_control():
    r = routes("stripe_webhook")
    assert not [c for c in facts("stripe_webhook", "outbound_call") if c["operation"].endswith("constructEvent")]
    assert r["POST /webhook"][1] == ["signing", "authn"]     # a verification that throws on a bad signature authenticates the sender
    sig = [c for c in facts("stripe_webhook", "control") if c["control_kind"] == "signing"]
    assert sig and sig[0]["evidence"][0]["start_line"] == 9
    assert r["POST /charge"][2] == ["Stripe API"]


# ---------------------------------------------------------------- stores (js-ts#7, js-ts#12, js-ts#14, coverage-real#14, consistency#0)
def test_js_ts_7_calls_into_project_code_are_not_store_clients():
    ir = run("code_not_store")[3]
    assert {s["name"] for s in ir["stores"]} == {"Postgres: heartbeat", "Postgres: items", "Postgres: users"}
    assert not gaps("code_not_store")
    r = routes("code_not_store")
    assert r["GET /users"][2] == ["Postgres: users"] and r["POST /users"][2] == ["Postgres: users"]
    assert r["GET /ping"][2] == ["Postgres: heartbeat"]
    assert r["POST /items"][2] == ["Postgres: items"]          # new ItemController(): linked by a call_edge fact


def test_js_ts_7_inherited_methods_and_mixed_exports():
    r = routes("code_ts_class")              # new OrderService(): find() is inherited from BaseService
    assert r["GET /orders/{id}"][2] == ["Postgres: orders"] and r["POST /orders"][2] == ["Postgres: orders"]
    assert {s["name"] for s in run("code_mixed_export")[3]["stores"]} == {"Postgres: users"}     # module.exports = { pool, findAll }


def test_js_ts_12_aws_sdk_v3_command_direction():
    acc = {f["evidence"][0]["start_line"]: f for f in facts("aws_v3", "store_access") if f["operation"] in ("read", "write")}
    assert acc[13]["operation"] == "write" and acc[13]["method"] == "PutObject"
    assert acc[17]["operation"] == "read" and acc[17]["method"] == "GetObject"
    assert acc[21]["operation"] == "read" and acc[25]["operation"] == "write"
    ir = run("aws_v3")[3]
    names = {n["id"]: n["name"] for k in ("processes", "stores") for n in ir[k]}
    flows = {(names.get(f["source"]), names.get(f["target"])) for f in ir["flows"]}
    assert ("S3", "GET /download/{k} handler") in flows and ("GET /download/{k} handler", "S3") not in flows


def test_js_ts_14_query_builders_and_raw_sql_name_the_table():
    r = routes("query_builders")
    assert r["GET /k/orders"][2] == ["Postgres: orders"] and r["POST /k/orders"][2] == ["Postgres: orders"]
    assert r["GET /k/items"][2] == ["Postgres: order_items"]
    assert r["GET /s/products"][2] == ["Postgres: products"] and r["GET /s/categories"][2] == ["Postgres: categories"]
    for p in ("GET /t/photos", "POST /t/photos", "DELETE /t/photos/{id}", "GET /t/photos/{id}"):
        assert r[p][2] == ["Postgres: photo"], p
    assert r["GET /r/accounts"][2] == ["Postgres: accounts"] and r["GET /r/invoices"][2] == ["Postgres: invoices"] and r["GET /r/payments"][2] == ["Postgres: payments"]
    assert not [s for s in run("query_builders")[3]["stores"] if "unresolved" in s["name"]] and not gaps("query_builders")
    ts = [f for f in facts("query_builders", "store_access") if f["file"] == "src/typeorm.ts" and f["operation"] in ("read", "write")]
    assert not [f for f in ts if f["evidence"][0]["start_line"] == 6]          # the getRepository declaration is not an access
    assert len([f for f in ts if f["evidence"][0]["start_line"] == 10]) == 1
    assert sorted(f["logical_name"] for f in facts("query_builders", "store_access") if f["file"] == "src/sequelize.js" and f["operation"] == "model_definition") == ["categories", "products"]


def test_js_ts_14_typeorm_repository_locals_are_scoped(tmp_path):
    (tmp_path / "package.json").write_text('{"name": "x", "dependencies": {"express": "4", "typeorm": "0.3", "pg": "8"}}')
    (tmp_path / "entities.ts").write_text("import { Entity } from 'typeorm';\n@Entity('users')\nexport class User {}\n@Entity('posts')\nexport class Post {}\n")
    (tmp_path / "ctrl.ts").write_text("import express from 'express';\nimport { getRepository, getManager } from 'typeorm';\nimport { User, Post } from './entities';\n"
                                      "const app = express();\napp.get('/users', async (req, res) => { const repo = getRepository(User); res.json(await repo.find()); });\n"
                                      "app.get('/posts', async (req, res) => { const repo = getManager().getRepository(Post); res.json(await repo.find()); });\napp.listen(1);\n")
    r = by_route(analyze(str(tmp_path))[3])
    assert r["GET /users"][2] == ["SQL database: users"] and r["GET /posts"][2] == ["SQL database: posts"]


def test_coverage_real_14_knex_and_sequelize_engines_and_tables():
    ir = run("knex_engine")[3]
    assert {s["name"] for s in ir["stores"]} == {"Postgres: users", "Postgres: tags", "Postgres: articles"}
    r = routes("knex_engine")
    assert r["GET /users/{id}"][2] == ["Postgres: users"] and r["POST /tags"][2] == ["Postgres: tags"] and r["GET /articles"][2] == ["Postgres: articles"]
    assert {s["name"] for s in run("sequelize_agg")[3]["stores"]} == {"MySQL: users", "MySQL: orders"}
    r = routes("sequelize_agg")
    assert r["POST /api/auth/signup"][2] == ["MySQL: users"] and r["GET /api/orders"][2] == ["MySQL: orders"]
    acc = [f for f in facts("sequelize_agg", "store_access") if f["operation"] in ("read", "write")]
    assert acc and all(f["technology"] == "mysql" and f["logical_name"] for f in acc)


def _instance_views(name):
    ir = run(name)[3]
    names = {n["id"]: n["name"] for k in ("processes", "stores") for n in ir[k]}
    r = by_route(ir)
    stores = {s["name"]: s["data_classes"] for s in ir["stores"]}
    writes = sorted((f["file"], f["logical_name"], f["method"]) for f in facts(name, "store_access") if f["operation"] == "write")
    flows = sorted((names.get(f["source"]), names.get(f["target"])) for f in ir["flows"] if names.get(f["target"]) in stores)
    return {k: v[2] for k, v in r.items()}, flows, stores, writes


def test_consistency_0_model_instances_are_typed_in_their_own_scope():
    reach, flows, stores, writes = _instance_views("instance_scope")
    assert reach["POST /users/{id}"] == ["MongoDB: User"] and reach["POST /orders/{id}"] == ["MongoDB: Order"] and reach["GET /report"] == []
    assert writes == [("src/app.js", "Order", "save"), ("src/app.js", "User", "save")]      # PDFKit doc.save() is not a store write
    assert stores["MongoDB: User"] == ["pii"] and stores["MongoDB: Order"] == []
    assert _instance_views("instance_scope_swapped") == (reach, flows, stores, writes)


def test_consistency_0_helper_results_are_typed():
    reach, _flows, stores, writes = _instance_views("instance_helper")
    assert ("src/user.service.js", "User", "save") in writes and ("src/app.js", "User", "remove") in writes
    assert set(stores) == {"MongoDB: User"}
    assert reach["POST /users"] == reach["PATCH /users/{id}"] == reach["DELETE /users/{id}"] == ["MongoDB: User"]


def test_consistency_14_typeorm_default_table_names():
    assert {s["name"] for s in run("typeorm_mixed")[3]["stores"]} == {"Postgres: tag", "Postgres: comment", "Postgres: article_entity"}
    assert routes("typeorm_mixed")["GET /api/articles"][2] == ["Postgres: article_entity"]


# ---------------------------------------------------------------- Koa and Fastify (js-ts#10, coverage-real#11, js-ts#4)
def test_js_ts_10_koa_router_prefix_and_routes_mounts():
    r = routes("koa_prefix")
    assert set(r) == {"GET /api/ping", "GET /api/users", "POST /api/users/{id}/roles"}
    assert r["GET /api/users"][1] == ["authn"] and r["POST /api/users/{id}/roles"][1] == ["authn"] and r["GET /api/ping"][1] == []
    assert not any("is not mounted" in g["detail"] for g in run("koa_prefix")[3]["gaps"] if g.get("detail"))
    assert [f for f in facts("koa_prefix", "router") if f["local"] == "api"][0]["own_prefix"] == "/api"
    assert r["GET /api/users"][2] == ["Postgres: users"] and r["POST /api/users/{id}/roles"][2] == ["Postgres: user_roles"]


def test_js_ts_10_express_x_middleware_calls_stay_controls(tmp_path):
    (tmp_path / "package.json").write_text('{"name": "x", "dependencies": {"express": "4"}}')
    (tmp_path / "auth.js").write_text("exports.middleware = () => (req, res, next) => (req.user ? next() : res.sendStatus(401));\n")
    (tmp_path / "app.js").write_text("const express = require('express');\nconst auth = require('./auth');\nconst app = express();\n"
                                     "app.use(auth.middleware());\napp.get('/orders', (req, res) => res.json([]));\napp.listen(1);\n")
    assert by_route(analyze(str(tmp_path))[3])["GET /orders"][1] == ["authn"]


def test_coverage_real_11_koa_del_prefix_and_nested_routes():
    r = routes("koa_mounts")
    assert set(r) == {"GET /api/users", "DELETE /api/users/{id}", "GET /api/items", "DELETE /api/items/{id}"}
    assert ctl_names("koa_mounts", "DELETE /api/users/{id}") == ["authn:auth", "security_headers:helmet"]
    assert all("security_headers" in v[1] for v in r.values())
    assert [f for f in facts("koa_mounts", "router") if f["file"] == "routes/items.js"][0]["own_prefix"] == "/items"


def test_js_ts_4_fastify_route_objects_options_and_package_plugins():
    r = routes("fastify_more")
    assert set(r) == {"GET /about", "GET /version", "GET /items", "PUT /items/{id}", "PATCH /items/{id}", "GET /items/orders", "GET /v1/me"}
    assert r["PUT /items/{id}"][1] == ["rate_limit", "authn"] and r["PUT /items/{id}"][2] == ["Postgres: items"]
    assert r["GET /items"][2] == ["Postgres: items"]
    assert r["GET /about"][1] == ["rate_limit"]
    assert not [c for c in run("fastify_more")[3]["controls"] if c["kind"] == "authn" and "jwt" in c["name"].lower()]
    assert {"no authentication control detected on GET /about", "no authentication control detected on GET /items/orders"} <= unauth("fastify_more")
    assert sorted(r["GET /v1/me"][1]) == ["authn", "rate_limit"] and "no authentication control detected on GET /v1/me" not in unauth("fastify_more")
    assert not gaps("fastify_more")


def test_js_ts_4_fastify_autoload_and_autohooks():
    r = routes("fastify_autoload")
    assert set(r) == {"GET /api", "GET /api/tasks"}
    assert r["GET /api/tasks"][1] == ["authn"] and r["GET /api"][1] == []
    assert not gaps("fastify_autoload")


# ---------------------------------------------------------------- Next.js (js-ts#9, coverage-real#3)
def test_js_ts_9_next_exports_wrappers_and_session_checks():
    r = routes("next_exports")
    assert set(r) == {"ANY /api/users", "ANY /api/invoices", "GET /api/orders", "POST /api/orders", "GET /api/auth/{nextauth}", "POST /api/auth/{nextauth}"}
    assert ctl_names("next_exports", "ANY /api/users") == ["authn:getServerSession"] and r["ANY /api/users"][2] == ["SQL database: user"]
    assert ctl_names("next_exports", "ANY /api/invoices") == ["authn:withAuth"] and r["ANY /api/invoices"][2] == ["SQL database: invoice"]
    assert r["GET /api/orders"][1] == ["authn"] and r["GET /api/orders"][2] == ["SQL database: order"]
    assert r["POST /api/orders"][1] == [] and "no authentication control detected on POST /api/orders" in unauth("next_exports")
    assert r["GET /api/auth/{nextauth}"][1] == [] and r["POST /api/auth/{nextauth}"][1] == []


def test_js_ts_9_session_read_without_rejection_is_not_authentication(tmp_path):
    (tmp_path / "package.json").write_text('{"name": "x", "dependencies": {"next": "14", "next-auth": "4"}}')
    os.makedirs(tmp_path / "app" / "api" / "me")
    (tmp_path / "app" / "api" / "me" / "route.ts").write_text("import { getServerSession } from 'next-auth';\n"
                                                             "export async function GET() { const session = await getServerSession(); return Response.json(session?.user ?? null); }\n")
    r = by_route(analyze(str(tmp_path))[3])
    assert r["GET /api/me"][1] == []


def test_coverage_real_3_route_tsx_reexport_and_guarded_route():
    r = routes("next_taxonomy")
    assert set(r) == {"GET /api/og", "GET /api/posts", "GET /api/auth/{nextauth}", "POST /api/auth/{nextauth}"}
    assert r["GET /api/posts"][1] == ["authn"] and r["GET /api/posts"][2] == ["Postgres: posts"]
    assert r["GET /api/og"][1] == []


# ---------------------------------------------------------------- consumers (js-ts#13)
def test_js_ts_13_queue_and_websocket_consumers_are_entry_points():
    eps = {e["path"]: e for e in run("consumers")[3]["entry_points"]}
    names = {n["id"]: n["name"] for k in ("processes", "entities", "stores") for n in run("consumers")[3][k]}
    want = {"email": "mail.example.net", "thumbnails": "img.example.net", "audit-events": "audit.example.org", "orders": "billing.example.com",
            "chat message": "Redis: chat:*", "notification received": "notify.example.org", "items.get": "inventory.example.com",
            "order.created": "ledger.example.com", "typing": "presence.example.com"}
    for path, target in want.items():
        assert path in eps, path
        assert eps[path]["protocol"] != "http"
        assert target in {names[x] for x in eps[path]["reaches"]}, path
    assert eps["audit-events"]["protocol"] == "kafka" and eps["orders"]["protocol"] == "amqp"
    assert {eps[p]["protocol"] for p in ("chat message", "notification received", "typing")} == {"websocket"}
    assert "disconnect" not in eps


# ---------------------------------------------------------------- NestJS (js-ts#3, js-ts#11, js-ts#2)
def test_js_ts_3_nest_multiline_decorators():
    r = routes("nest_multiline")
    assert set(r) == {"GET /admin/users", "POST /admin/users", "PUT /admin/users/{id}", "DELETE /admin/users/{id}", "PATCH /admin/users/{id}", "GET /admin/users/{id}"}
    for k, v in r.items():
        assert sorted(v[1]) == ["authn", "authz"] and v[2] == ["SQL database: users"], k
    handlers = {e["handler_symbol"] for e in facts("nest_multiline", "entry_point")}
    assert handlers == {"AdminController." + m for m in ("listUsers", "createUser", "updateUser", "deleteUser", "patchUser", "getUser")}
    assert not unauth("nest_multiline")


def test_js_ts_11_nest_array_constant_and_versioned_paths():
    r = routes("nest_array_controller")
    assert set(r) == {"GET /api/items", "GET /api/products", "POST /api/items/{id}/buy", "POST /api/products/{id}/buy"}
    assert r["POST /api/items/{id}/buy"][1] == ["authn"] and r["POST /api/products/{id}/buy"][1] == ["authn"] and r["GET /api/items"][1] == []
    r = routes("nest_route_args")
    assert {"GET /api/orders/{orderId}", "GET /api/orders/export", "POST /api/orders/bulk", "POST /api/orders/batch"} <= set(r) and len(r) == 5
    assert r["GET /api/orders/export"][1] == ["authn"]
    dele = [k for k in r if k.startswith("DELETE /api/orders/")]
    assert len(dele) == 1 and r[dele[0]][1] == ["authn"]
    assert any(g["path"] == "src/orders.controller.ts" and "buildPath" in g["detail"] for g in gaps("nest_route_args"))
    assert set(routes("nest_uri_versioning")) == {"GET /api/v2/cats", "GET /api/v3/dogs", "GET /api/v1/dogs/breeds", "GET /api/v1/birds",
                                                   "GET /api/v2/birds", "GET /api/v4/status", "GET /api/health"}


def test_js_ts_2_nest_public_markers():
    r = routes("nest_public")
    assert len(r) == 13
    public = ["POST /auth/login", "POST /auth/register", "POST /auth/refresh", "POST /auth/reset", "GET /catalog", "GET /pages",
              "GET /orders/track", "GET /orders/quote", "GET /orders/prices"]
    for p in public:
        assert r[p][1] == [], p
        assert f"no authentication control detected on {p}" in unauth("nest_public"), p
    assert ctl_names("nest_public", "GET /auth/profile") == ["authn:JwtAuthGuard"] and ctl_names("nest_public", "POST /orders") == ["authn:JwtAuthGuard"]
    for p in ("POST /webhooks/stripe", "GET /partners/feed"):       # a guard that never reads the marker still applies
        assert "authn:ApiKeyGuard" in ctl_names("nest_public", p)
        assert f"no authentication control detected on {p}" not in unauth("nest_public")
    eps = {e["handler_symbol"]: e for e in facts("nest_public", "entry_point")}
    assert eps["WebhooksController.stripe"]["bypasses"] == ["JwtAuthGuard"] and not eps["WebhooksController.stripe"].get("anonymous")


def test_js_ts_2_guard_that_ignores_the_marker_keeps_the_route_authenticated():
    assert "authn:JwtGuard" in ctl_names("nest_public_adv", "GET /a/open")         # passport AuthGuard subclass never reads it
    assert ctl_names("nest_public_adv2", "GET /a/open") == ["rate_limit:ThrottlerGuard"]   # delegated read: assumed bypassed, with a gap
    assert any("assumed bypassed" in g["detail"] for g in gaps("nest_public_adv2"))


def test_js_ts_3_unparsable_controller_falls_back_to_the_line_scanner(tmp_path):
    (tmp_path / "package.json").write_text('{"name": "x", "dependencies": {"@nestjs/core": "10", "@nestjs/common": "10"}}')
    (tmp_path / "c.controller.ts").write_text("import { Controller, Get } from '@nestjs/common';\n@Controller('c')\nexport class C {\n"
                                              "  @Get('a')\n  a() { return 1; }\n  @Get('b')\n  b() {{ return 2; }\n}\n")
    assert "GET /c/a" in by_route(analyze(str(tmp_path))[3])


# ---------------------------------------------------------------- passport (synthesis#12, detector half)
def test_synthesis_12_passport_strategies_and_oauth_start_routes():
    r = routes("passport_oauth")
    assert {"GET /auth/github", "GET /auth/linkedin"} <= set(r)
    assert r["GET /auth/github"][1] == ["authn"]
    strat = {f["strategy"]: f for f in facts("passport_oauth", "auth_strategy")}
    assert strat["github"]["provider"] == "GitHub" and strat["github"]["verify_span"] == [8, 15]
    assert strat["linkedin"]["provider"] == "LinkedIn" and strat["linkedin"]["token_host"] == "www.linkedin.com"
    cb = [c for c in facts("passport_oauth", "control") if c.get("strategy") == "github"]
    assert cb


def test_round4_js_fixtures_are_deterministic():
    import json
    a = json.dumps(analyze(os.path.join(FX, "nest_public"))[3], sort_keys=True)
    b = json.dumps(analyze(os.path.join(FX, "nest_public"))[3], sort_keys=True)
    assert a == b


def test_fastify_autoload_autoprefix_and_dirname_prefix_off(tmp_path):
    """@fastify/autoload with dir from import.meta.url, dirNameRoutePrefix: false, and per-file autoPrefix."""
    from code2design.pipeline import analyze
    (tmp_path / "package.json").write_text('{"type": "module", "main": "app.js", "scripts": {"start": "fastify start app.js"}, "dependencies": {"fastify": "4", "@fastify/autoload": "5"}}')
    (tmp_path / "app.js").write_text(
        "import AutoLoad from '@fastify/autoload'\nimport { join } from 'desm'\n"
        "export default async function (fastify, opts) {\n"
        "  await fastify.register(AutoLoad, { dir: join(import.meta.url, 'routes'), dirNameRoutePrefix: false })\n}\n")
    (tmp_path / "server.js").write_text(
        "import Fastify from 'fastify'\nimport app from './app.js'\nconst server = Fastify()\nserver.register(app)\nserver.listen({ port: 3000 })\n")
    (tmp_path / "routes" / "redirect").mkdir(parents=True)
    (tmp_path / "routes" / "admin.js").write_text(
        "export const autoPrefix = '/_app'\nexport default async function (fastify) {\n  fastify.get('/refresh', async () => 'ok')\n}\n")
    (tmp_path / "routes" / "redirect" / "index.js").write_text(
        "export default async function (fastify) {\n  fastify.get('/*', async () => 'ok')\n}\n")
    ir = analyze(str(tmp_path))[3]
    eps = {e["method"] + " " + e["path"] for e in ir["entry_points"]}
    assert "GET /_app/refresh" in eps
    assert not any(p.startswith("GET /redirect") for p in eps)


def test_passthrough_jwt_and_role_value_checks_are_not_auth(tmp_path):
    """koa-jwt with passthrough: true only attaches identity; checkRolesExisted validates request values."""
    from code2design.pipeline import analyze
    from code2design.model import classify_control
    (tmp_path / "package.json").write_text('{"main": "server.js", "dependencies": {"koa": "2", "koa-router": "12", "koa-jwt": "4"}}')
    (tmp_path / "jwt.js").write_text("const koaJwt = require('koa-jwt')\nmodule.exports = koaJwt({ secret: process.env.SECRET, passthrough: true })\n")
    (tmp_path / "auth.js").write_text("module.exports = async (ctx, next) => {\n  if (!ctx.state.user) ctx.throw(401)\n  return next()\n}\n")
    (tmp_path / "server.js").write_text(
        "const Koa = require('koa')\nconst Router = require('koa-router')\nconst jwt = require('./jwt')\nconst auth = require('./auth')\n"
        "const app = new Koa()\nconst router = new Router()\napp.use(jwt)\n"
        "router.get('/open', async ctx => { ctx.body = 1 })\nrouter.post('/closed', auth, async ctx => { ctx.body = 1 })\n"
        "app.use(router.routes())\napp.listen(3000)\n")
    ir = analyze(str(tmp_path))[3]
    kinds = {c["id"]: c["kind"] for c in ir["controls"]}
    by = {e["method"] + " " + e["path"]: {kinds[c] for c in e.get("controls", [])} for e in ir["entry_points"]}
    assert "authn" not in by["GET /open"]
    assert "authn" in by["POST /closed"]
    assert classify_control("verifySignUp.checkRolesExisted") == "input_validation"
    assert classify_control("authJwt.isAdmin") == "authz"
