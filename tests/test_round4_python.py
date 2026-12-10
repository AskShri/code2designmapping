"""Round 4 review findings for the Python detector (fixtures in tests/fixtures4/python)."""
import os
from conftest import ROOT
from helpers import model, by_route
from code2design.pipeline import analyze
from code2design.model import classify_control

FX = os.path.join(ROOT, "tests", "fixtures4", "python")


def fx(name):
    return os.path.join(FX, name)


def controls(ir):
    """'METHOD /path' -> [(kind, name, conditional)]"""
    ctl = {c["id"]: c for c in ir["controls"]}
    return {f"{e['method']} {e['path']}": [(ctl[c]["kind"], ctl[c]["name"], bool(ctl[c].get("conditional"))) for c in e["controls"]] for e in ir["entry_points"]}


def unauth(ir):
    """Routes with no unconditional authentication (a conditionally registered guard is never credited)."""
    out = []
    for w in ir["weaknesses"]:
        if w["kind"] == "unauthenticated_entry_point":
            n = w["name"]
            out.append(n.split(" on ", 1)[1] if n.startswith("no authentication") else n.split(" depends on ", 1)[0].replace("authentication on ", ""))
    return sorted(out)


# ---------------------------------------------------------------- consistency#2, python#3: Flask request hooks
def test_flask_hook_forms_call_nested_redirect_delegation():
    ir = model(fx("flask_hook_forms"))
    r = by_route(ir)
    for route in ("GET /called/items", "GET /redirecting/items", "GET /delegating/items", "GET /nested/items"):
        assert r[route][1] == ["authn"], route
    assert r["GET /plain/items"][1] == []
    assert len(ir["controls"]) == 4 and all(c["scope"] == "router" and len(c["applies_to"]) == 1 for c in ir["controls"])
    assert unauth(ir) == ["GET /plain/items"]


def test_flask_hook_call_form_parity_with_express():
    ir = model(fx("flask_hook_call"))
    r = by_route(ir)
    assert r["POST /api/items"][1] == ["authn"] and r["GET /api/items/{item_id}"][1] == ["authn"]
    assert len(ir["controls"]) == 1 and len(ir["controls"][0]["applies_to"]) == 2
    assert unauth(ir) == ["GET /public"]


def test_flask_before_request_forms_and_non_auth_hooks():
    ir = model(fx("flask_before_request_forms"))
    c = controls(ir)
    kinds = {k: [x[0] for x in v] for k, v in c.items()}
    for route in ("GET /ok/users", "GET /factory/secret", "GET /callform/users", "GET /wrapped/users", "GET /redirect/users", "GET /helper/things"):
        assert kinds[route] == ["authn"], route
    assert "authn" not in kinds["POST /csrf/transfer"]        # CSRF token check with abort(403)
    assert kinds["GET /ipblock/public"] == []                 # address block list; "Unauthorized" only in a docstring
    assert kinds["GET /optional/public"] == []                # verify_jwt_in_request(optional=True)
    assert unauth(ir) == ["GET /exempt/secret", "GET /ipblock/public", "GET /optional/public", "POST /csrf/transfer", "POST /exempt/login"]   # an allow-list guard is conditional, so never credited
    for route in ("POST /exempt/login", "GET /exempt/secret"):    # request.endpoint allow-list
        assert [(k, cond) for k, _n, cond in c[route]] == [("authn", True)]


def test_flask_hook_lookup_is_scope_aware(tmp_path):
    (tmp_path / "app.py").write_text(
        "from flask import Flask, Blueprint, jsonify, abort\napp = Flask(__name__)\n"
        "class Validator:\n    def check(self, x):\n        if not x:\n            abort(401)\n"
        "bp = Blueprint('bp', __name__)\n"
        "def make():\n    def check():\n        pass\n    bp.before_request(check)\nmake()\n"
        "@bp.route('/items')\ndef items(): return jsonify([])\n"
        "app.register_blueprint(bp, url_prefix='/api')\n")
    assert by_route(analyze(str(tmp_path))[3])["GET /api/items"][1] == []     # the method named check is not the hook


# ---------------------------------------------------------------- consistency#4: decorator order
def test_control_decorator_above_route_decorator_does_not_protect_it():
    ir = model(fx("flask_deco_order"))
    c = controls(ir)
    assert c["GET /misordered"] == [] and c["GET /ordered"] == [("authn", "login_required", False)]
    assert unauth(ir) == ["GET /misordered"]
    assert len(ir["controls"]) == 1 and len(ir["controls"][0]["applies_to"]) == 1
    assert any(g.get("path") == "app.py" and "@login_required" in g["detail"] and "above the route decorator" in g["detail"] for g in ir["gaps"])
    s = controls(model(fx("flask_deco_sandwich")))
    assert s["GET /outer"] == [("authn", "login_required", False)] and s["GET /inner"] == []


def test_route_decorator_with_trailing_comment(tmp_path):
    (tmp_path / "app.py").write_text("from flask import Flask\nfrom flask_login import login_required\napp = Flask(__name__)\n\n"
                                     "@app.route('/a')  # comment\n@login_required\ndef a():\n    return 'x'\n")
    assert by_route(analyze(str(tmp_path))[3])["GET /a"][1] == ["authn"]


# ---------------------------------------------------------------- python#0: csrf_exempt is a weakness, not a control
def _csrf_weak(ir):
    names = {e["id"]: f"{e['method']} {e['path']}" for e in ir["entry_points"]}
    procs = {p["id"]: p["name"] for p in ir["processes"]}
    return sorted((w["name"], tuple(sorted(names.get(a) or procs.get(a, a) for a in w["applies_to"]))) for w in ir["weaknesses"] if w["kind"] == "csrf_disabled")


def test_csrf_exempt_is_a_csrf_disabled_weakness():
    ir = model(fx("dj_csrf_exempt"))
    c = controls(ir)
    assert c["ANY /hook"] == [] and [k for k, _n, _c in c["ANY /form"]] == ["csrf"]
    w = [x for x in ir["weaknesses"] if x["kind"] == "csrf_disabled"]
    assert len(w) == 1 and w[0]["cwe"] == "CWE-352" and w[0]["evidence"][0]["path"] == "hooks/views.py"
    assert _csrf_weak(ir) == [("CSRF protection disabled on webhook (csrf_exempt)", ("ANY /hook",))]   # attached to the route it affects


def test_csrf_exempt_variants_and_passive_csrf_helpers():
    ir = model(fx("dj_csrf_variants"))
    r = by_route(ir)
    assert [n for n, _a in _csrf_weak(ir)] == ["CSRF protection disabled on MethodDeco (csrf_exempt)", "CSRF protection disabled on deco (csrf_exempt)",
                                               "CSRF protection disabled on views.Wrapped (csrf_exempt)", "CSRF protection disabled on views.wrapped (csrf_exempt)"]
    assert ("CSRF protection disabled on views.wrapped (csrf_exempt)", ("ANY /wrapped handler",)) in _csrf_weak(ir)
    assert r["ANY /wrapped"][2] == ["SQL database: app_note"] and r["POST /wrapped-class"][2] == ["SQL database: app_note"]   # wrapper unwrapped
    assert r["ANY /cookie"][1] == [] and r["ANY /token"][1] == []
    assert classify_control("ensure_csrf_cookie") is None and classify_control("requires_csrf_token") is None and classify_control("csrf_protect") == "csrf"
    fl = model(fx("flask_csrf_exempt"))
    assert [n for n, _a in _csrf_weak(fl)] == ["CSRF protection disabled on hook (csrf.exempt)"]


# ---------------------------------------------------------------- python#2: Security(), scheme instances, transitive dependencies
def test_fastapi_security_scopes_schemes_and_dependency_chains():
    ir = model(fx("fastapi_security"))
    r = {k: sorted(v[1]) for k, v in by_route(ir).items()}
    for route in ("GET /active", "GET /active-decorator", "GET /key", "GET /basic", "GET /transitive", "GET /direct"):
        assert r[route] == ["authn"], route
    for route in ("GET /scoped", "GET /scoped-default", "DELETE /scoped-decorator", "GET /scoped-alias", "GET /admin/stats", "GET /reports/daily"):
        assert r[route] == ["authn", "authz"], route
    for route in ("GET /public", "GET /paged", "GET /optional"):
        assert r[route] == [], route
    assert unauth(ir) == ["GET /optional", "GET /paged", "GET /public"]
    assert classify_control("get_current_active_user") == "authn" and classify_control("verify_api_key") == "authn"
    assert classify_control("get_openai_api_key") is None and classify_control("load_api_keys") is None


# ---------------------------------------------------------------- python#13: optional jwt, staff and test decorators
def test_optional_and_django_permission_decorators():
    c = controls(model(fx("flask_optional_jwt")))
    assert c["GET /v/optional"] == [] and c["GET /v/strict"] == [("authn", "jwt_required", False)]
    assert classify_control("jwt_required", "optional=True") is None and classify_control("jwt_required", "") == "authn"
    ir = model(fx("dj_staff_decorators"))
    c = controls(ir)
    assert c["ANY /staff"] == [("authz", "staff_member_required", False)] and c["ANY /su"] == [("authz", "user_passes_test", False)]
    assert c["GET /drfadmin"] == [("authz", "IsAdminUser", False)] and c["GET /drfauth"] == [("authn", "IsAuthenticated", False)]   # @api_view(["GET"])
    assert c["ANY /li"] == [("authn", "login_required", False)]
    assert unauth(ir) == []
    assert classify_control("admin_required") == "authz" and classify_control("require_admin") == "authz"


# ---------------------------------------------------------------- python#1: include_router(module.router, dependencies=[...])
def test_include_router_dependencies_reach_module_referenced_routers():
    facts, ir = analyze(fx("fastapi_include_dotted"))[1], model(fx("fastapi_include_dotted"))
    c = controls(ir)
    for route in ("GET /accounts", "PATCH /accounts/{aid}"):
        assert c[route] == [("authn", "get_current_user", False)], route
    assert c["GET /health"] == []
    assert [len(x["applies_to"]) for x in ir["controls"]] == [2]
    assert not [w for w in unauth(ir) if "/accounts" in w]
    rc = [f for f in facts.by_kind("control") if f["scope"] == "router"]
    mounts = [(m["child_file"], m["child_local"]) for m in facts.by_kind("router_mount")]
    assert [(f["router_file"], f["router"]) for f in rc] == [("app/routers/accounts.py", "router")] and mounts == [("app/routers/accounts.py", "router")]
    t = by_route(model(fx("fastapi_include_tworouters")))
    assert t["GET /private/me"][1] == ["authn"] and t["GET /ping"][1] == []
    for name in ("fastapi_include_bare", "fastapi_include_kw", "fastapi_include_reexport"):
        r = by_route(model(fx(name)))
        assert all(v[1] == ["authn"] for k, v in r.items() if "/users" in k or "/accounts" in k) and len([k for k in r if "/users" in k or "/accounts" in k]) == 2, name


# ---------------------------------------------------------------- python#4, coverage-real#13: Django roots and regex routes
def _paths(ir):
    return {e["path"] for e in ir["entry_points"]}


def test_django_root_urlconf_by_reachability_and_regex_routes():
    idx, facts, _cg, ir = analyze(fx("dj_include_root"))
    roots = {f["file"]: f["root"] for f in facts.by_kind("router")}
    assert roots["blog/urls.py"] is False and roots["mysite/urls.py"] is True
    assert [(m["file"], m["prefix"], m["child_file"]) for m in facts.by_kind("router_mount")] == [("mysite/urls.py", "blog/", "blog/urls.py")]
    assert set(by_route(ir)) == {"ANY /blog", "ANY /blog/{pk}", "ANY /blog/legacy/{pk}"}
    assert not any("not mounted" in g["detail"] for g in ir["gaps"])
    assert _paths(model(fx("dj_repath"))) == {"/legacy/{pk}", "/articles/{year}", "/users/{param}", "/files/{path}", "/api/v1", "/{slug}/comments/{id}",
                                              "/robots.txt", "/{param}/about", "/plain/{pk}"}
    assert all(p.startswith("/blog") for p in _paths(model(fx("dj_nosettings"))))
    two = model(fx("dj_two_projects"))
    assert all(p.startswith(("/blog", "/admin")) for p in _paths(two)) and not any("not mounted" in g["detail"] for g in two["gaps"])
    assert {"/shop/cart", "/blog"} <= _paths(model(fx("dj_include_module")))
    rr = model(fx("dj_regex_routes"))
    assert _paths(rr) == {"/api/orders/{order_id}", "/api/items/{param}", "/api/ping"}
    assert not any(x in p for p in _paths(rr) for x in ("(?P", "(", "\\", "/?", "?"))


# ---------------------------------------------------------------- python#14, coverage-real#8, synthesis#10: model tables, inheritance, fields
def _store_names(ir):
    return sorted(s["name"] for s in ir["stores"])


def test_django_and_flask_sqlalchemy_default_table_names_and_single_access_per_chain():
    _idx, facts, _cg, ir = analyze(fx("dj_default_tables"))
    assert _store_names(ir) == ["Postgres: blog_blogcomment", "Postgres: blog_post"]
    r = by_route(ir)
    assert r["ANY /posts"][2] == r["ANY /raw"][2] == ["Postgres: blog_post"]
    assert "Postgres: blog_blogcomment" in r["ANY /d/{pk}"][2] and r["ANY /comments"][2] == ["Postgres: blog_blogcomment"]
    acc = lambda line: [(f["operation"], f["method"]) for f in facts.by_kind("store_access") if f["file"] == "blog/views.py" and f["evidence"][0]["start_line"] == line]
    assert acc(17) == [("write", "objects.filter.update")] and [m for _o, m in acc(22)] == ["objects.select_related.get"]
    upd = r["ANY /upd"][0]["process"]
    assert not [f for f in ir["flows"] if f["target"] == upd and f["source"].startswith("store:")]
    _idx, facts, _cg, fsa = analyze(fx("fsa_default_tables"))
    assert _store_names(fsa) == ["Postgres: blog_post"]
    assert len({tuple(v[2]) for v in by_route(fsa).values()}) == 1
    assert all(f.get("logical_name") for f in facts.by_kind("store_access") if f["operation"] in ("read", "write"))


def test_django_models_through_abstract_and_user_bases_in_any_file_order(tmp_path):
    names = ["Postgres: app_article", "Postgres: app_author", "Postgres: app_book", "Postgres: app_comment"]
    assert _store_names(model(fx("dj_abstract_models"))) == sorted(names + ["Postgres: zcore_baseitem"])
    import shutil
    shutil.copytree(fx("dj_abstract_models"), tmp_path / "r")
    (tmp_path / "r" / "zcore").rename(tmp_path / "r" / "acore")
    m = tmp_path / "r" / "app" / "models.py"
    m.write_text(m.read_text().replace("zcore", "acore"))
    assert _store_names(analyze(str(tmp_path / "r"))[3]) == sorted(names + ["Postgres: acore_baseitem"])


def test_inherited_model_fields_carry_pii_to_the_store():
    ir = model(fx("sqlmodel_inherited_fields"))
    sch = next(s for s in ir["schemas"] if s["identity"] == ["schema", "app/models.py", "user"])
    assert {"email", "full_name", "id", "hashed_password"} <= {f["name"] for f in sch["fields"]}
    store = next(s for s in ir["stores"] if s["name"] == "Postgres: user")
    assert store["data_classes"] == ["credential", "pii"]
    assert store["id"] in next(a for a in ir["assets"] if a["name"] == "Personal data (PII)")["held_by"]
    assert any("pii" in f.get("payload", {}).get("data_classes", []) for f in ir["flows"] if f["source"] == store["id"])


# ---------------------------------------------------------------- python#11: sessions named db, result chains, db.func
def _acc_routes(path):
    _idx, facts, _cg, ir = analyze(path)
    names = {n["id"]: n["name"] for k in ("processes", "entities", "stores") for n in ir[k]}
    eps = {f"{e['method']} {e['path']}": sorted(names[x] for x in e["reaches"] if x.startswith("store:")) for e in ir["entry_points"]}
    return eps, [f for f in facts.by_kind("store_access") if f["operation"] in ("read", "write")], ir


def test_sqlalchemy_session_named_db_and_result_chains():
    eps, acc, ir = _acc_routes(fx("fastapi_db_session"))
    assert all(f["logical_name"] for f in acc)
    assert "Postgres (table unresolved)" not in _store_names(ir)
    assert eps["GET /users/{user_id}"] == ["Postgres: users"] and eps["POST /items"] == ["Postgres: items"]
    assert eps["DELETE /items/{item_id}"] == ["Postgres: items"] and eps["GET /stats"] == ["Postgres: users"]
    assert {(f["method"], f["operation"], f["logical_name"]) for f in acc} == {
        ("query", "read", "users"), ("add", "write", "items"), ("get", "read", "items"), ("delete", "write", "items"), ("execute", "write", "items"), ("scalars", "read", "users")}
    assert not [g for g in ir["gaps"] if "declared but no code access" in g["detail"]]
    eps, acc, ir = _acc_routes(fx("flask_db_session"))
    assert {(f["method"], f["operation"], f["logical_name"]) for f in acc} == {("scalars", "read", "users"), ("scalar", "read", "users"), ("execute", "write", "users")}
    assert eps == {"GET /users": ["Postgres: users"], "GET /count": ["Postgres: users"], "DELETE /users": ["Postgres: users"]}


# ---------------------------------------------------------------- python#12: pymongo subscripts and get_collection
def test_pymongo_database_and_collection_aliases():
    ir = model(fx("pymongo_subscript"))
    r = by_route(ir)
    assert {k: v[2] for k, v in r.items()} == {"GET /a": ["MongoDB: products"], "POST /b": ["MongoDB: users"], "GET /c": ["MongoDB: orders"],
                                               "GET /d": ["MongoDB: products"], "POST /e": ["MongoDB: audit"]}
    assert _store_names(ir) == ["MongoDB: audit", "MongoDB: orders", "MongoDB: products", "MongoDB: users"]
    writes = {f["target"] for f in ir["flows"] if f["target"].startswith("store:")}
    assert {s["name"] for s in ir["stores"] if s["id"] in writes} == {"MongoDB: users", "MongoDB: audit"}
    assert by_route(model(fx("pymongo_subq_negative")))["GET /z"][2] == []      # cur.fetchall()[0] is a row, not a client


# ---------------------------------------------------------------- python#9: HTTP clients bound by with ... as
def test_http_clients_bound_by_with_and_base_url():
    _idx, facts, _cg, ir = analyze(fx("http_with_clients"))
    r = by_route(ir)
    assert {k: v[2] for k, v in r.items() if not v[0].get("provided_by")} == {"GET /price/{item_id}": ["prices.example.com"], "GET /geo": ["geo.example.net"], "GET /rates": ["rates.example.com"],
                                               "GET /fx": ["fx.example.org"], "GET /control": ["control.example.org"]}
    assert ir["stores"] == []
    assert not [f for f in facts.by_kind("store_access") if f.get("method") == "get"]
    assert {"prices.example.com", "geo.example.net", "rates.example.com", "fx.example.org", "control.example.org"} <= {f["host"] for f in facts.by_kind("outbound_call")}


# ---------------------------------------------------------------- python#10: clients created in another module, boto3 service names
def test_store_and_sdk_clients_imported_from_another_module():
    ir = model(fx("clients_cross"))
    r = by_route(ir)
    assert r["GET /cart/{uid}"][2] == ["Redis: cart:*"] and r["GET /products"][2] == ["MongoDB: products"]
    assert r["POST /enqueue"][2] == ["SQS"] and r["POST /mail"][2] == ["AWS SES"]
    assert [e["name"] for e in ir["entities"] if "AWS" in e["name"]] == ["AWS SES"]
    single = model(fx("clients_single"))
    rs = by_route(single)
    assert rs["GET /products"][2] == ["MongoDB: products"] and rs["POST /mail"][2] == ["AWS SES"]
    assert "AWS SDK" not in {e["name"] for e in single["entities"]}
    mod = by_route(model(fx("clients_module_import")))          # import svc.clients as c; from svc import clients
    assert mod["GET /cart/{uid}"][2] == ["Redis: cart:*"] and mod["POST /mail"][2] == ["AWS SES"]


# ---------------------------------------------------------------- python#5, python#7(a,f), python#8: class-based Flask resources
def test_flask_restful_resources_verbs_urls_prefix_and_method_decorators():
    ir = model(fx("flask_restful"))
    c = controls(ir)
    assert set(c) == {"GET /api/users/{user_id}", "PUT /api/users/{user_id}", "GET /api/users", "POST /api/users", "GET /api/people", "POST /api/people"}
    assert c["GET /api/users/{user_id}"] == c["PUT /api/users/{user_id}"] == [("authn", "login_required", False)]
    assert all(c[k] == [] for k in ("GET /api/users", "POST /api/users", "GET /api/people", "POST /api/people"))
    assert not any("not mounted" in g["detail"] for g in ir["gaps"])
    v2 = by_route(model(fx("flask_restful_v2")))      # Api(app, prefix="/v1", decorators=[auth.login_required])
    assert set(v2) == {"GET /v1/ping", "GET /v1/todos/{todo_id}", "DELETE /v1/todos/{todo_id}"} and all(v[1] == ["authn"] for v in v2.values())
    v1 = by_route(model(fx("flask_restful_v1")))      # method_decorators = [] on a subclass shadows the protected base
    assert v1["POST /v2/login"][1] == [] and v1["GET /v2/items"][1] == ["authn"] and v1["DELETE /v2/items/{item_id}"][1] == ["authz"]


def test_flask_methodview_and_resource_registered_by_rule():
    r = by_route(model(fx("flask_methodview")))
    assert set(r) == {"GET /v/users/{user_id}", "DELETE /v/users/{user_id}", "GET /r/users/{user_id}"}
    assert all(v[1] == ["authn"] and v[2] == ["Postgres: users"] for v in r.values())


def test_flask_restx_and_smorest_class_decorated_resources():
    for name in ("flask_restx", "flask_restx_add_resource"):
        ir = model(fx(name))
        c = controls(ir)
        r = by_route(ir)
        assert set(r) == {"GET /x/orders", "POST /x/orders", "GET /x/orders/{oid}"}, name
        assert c["GET /x/orders"] == c["GET /x/orders/{oid}"] == [("authn", "jwt_required", False)] and c["POST /x/orders"] == []
        assert all(v[2] == ["Postgres: orders"] for v in r.values())
    sm = by_route(model(fx("flask_smorest")))
    assert set(sm) == {"GET /pets"} and sm["GET /pets"][2] == ["Postgres: pets"]


# ---------------------------------------------------------------- python#6, python#7(b-d), coverage-real#4: DRF and Django class-based views
def test_drf_defaults_apply_to_drf_views_only_and_view_permissions_replace_them():
    ir = model(fx("drf_attribution"))
    c = controls(ir)
    r = by_route(ir)
    assert c["ANY /hook"] == [] and "ANY /hook" in unauth(ir)                      # plain Django view
    assert c["GET /openfn"] == [] and "ANY /openfn" not in c                       # @api_view(["GET"]) @permission_classes([AllowAny])
    assert c["POST /adminfn"] == [("authz", "IsAdminUser", False)]
    assert c["GET /nobody"] == [] and c["GET /feed"] == []
    assert c["GET /api/orders"] == [("authn", "IsAuthenticated", False)]
    assert r["POST /api/orders/{pk}/ship"][2] == ["S3"]


def test_django_class_view_mixins_method_decorator_and_inherited_permissions():
    c = controls(model(fx("dj_cbv")))
    assert c["POST /edit/{pk}"] == [("authz", "PermissionRequiredMixin", False)]
    assert c["GET /inherited"] == [("authn", "LoginRequiredMixin", False)]
    assert c["GET /decorated"] == [("authn", "login_required", False)]
    assert c["GET /stats"] == [("authz", "IsAdminUser", False)]


def test_drf_read_only_permissions_and_regex_routes():
    ir = model(fx("drf_remaining"))
    c = controls(ir)
    assert {"GET /api/orders/{order_id}", "DELETE /api/orders/{order_id}"} <= set(c)
    assert not any("(?P" in k or "/?" in k for k in c)
    assert c["DELETE /api/orders/{order_id}"] == [("authn", "IsAuthenticatedOrReadOnly", False)] and c["GET /api/orders/{order_id}"] == []
    assert "Postgres: shop_order" in _store_names(ir) and by_route(ir)["GET /api/orders/{order_id}"][2] == ["Postgres: shop_order"]
    assert {"GET /api/products", "POST /api/products", "GET /api/products/{pk}", "PUT /api/products/{pk}", "PATCH /api/products/{pk}", "DELETE /api/products/{pk}"} <= set(c)
