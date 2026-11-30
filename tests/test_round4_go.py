"""Round 4 Go detector regressions (docs/review-findings.md, fix-go)."""
import os
from conftest import ROOT
from helpers import model, by_route
from code2design.pipeline import analyze

FX = os.path.join(ROOT, "tests", "fixtures4", "go")


def fx(name):
    return os.path.join(FX, name)


def controls(ir):
    """'METHOD /path' -> [(kind, name, conditional)]"""
    ctl = {c["id"]: c for c in ir["controls"]}
    return {f"{e['method']} {e['path']}": [(ctl[c]["kind"], ctl[c]["name"], bool(ctl[c].get("conditional"))) for c in e["controls"]] for e in ir["entry_points"]}


def cwe306(ir):
    return sorted(w["name"] for w in ir["weaknesses"] if w.get("cwe") == "CWE-306")


def unmounted_gaps(ir):
    return [g for g in ir["gaps"] if "not mounted" in str(g.get("detail"))]


def test_gin_group_middleware_forms():
    """consistency#3: Group(prefix, mw) with a trailing comment, wrapped arguments, passed inline to a register
    function, a constant prefix, and two functions that both name their group g."""
    ir = model(fx("gin_group_forms"))
    r = by_route(ir)
    assert set(r) == {"GET /ping", "GET /ok/items", "GET /commented/items", "GET /wrapped/items", "GET /reports/items",
                      "GET /pub/info", "GET /priv/data", "GET /admin/stats"}
    for k in ("GET /ok/items", "GET /commented/items", "GET /wrapped/items", "GET /reports/items", "GET /priv/data", "GET /admin/stats"):
        assert r[k][1] == ["authn"], k
    assert r["GET /ping"][1] == [] and r["GET /pub/info"][1] == []
    assert cwe306(ir) == ["no authentication control detected on GET /pub/info"]
    assert not unmounted_gaps(ir)


def test_fiber_group_arg_and_use_classify_alike():
    """consistency#3 (c): Group("/a", basicauth.New(..)) and b.Use(basicauth.New(..)) give the same control."""
    ir = model(fx("fiber_group_vs_use"))
    c = controls(ir)
    assert c["GET /a/items"] == c["GET /b/things"] == [("authn", "basicauth.New", False)]
    assert cwe306(ir) == []


def test_middleware_constructor_forms_and_multiline_calls():
    """go-java-cs#2: pkg.New(..)/pkg.WithConfig(..) in Use, route arguments and multi-line Group calls;
    no spurious control from identifiers nested inside a middleware's arguments."""
    ir = model(fx("mw_ctor_forms"))
    c = controls(ir)
    assert c["POST /adm/reset"] == [("authn", "basicauth.New", False)]
    assert c["POST /key"] == [("authn", "keyauth.New", False)]
    assert c["GET /ml/b"] == [("authn", "jwtware.New", False)]
    assert c["GET /u/b"] == [("authn", "echojwt.WithConfig", False)]
    assert c["GET /v/c"] == [("authn", "middleware.JWTWithConfig", False)]
    assert c["GET /open"] == []
    assert cwe306(ir) == ["no authentication control detected on GET /open"]


def test_echo_multiline_group_jwt_with_skipper_is_conditional():
    """coverage-real#5: a Group whose middleware spans lines; a JWT config with a Skipper is conditional."""
    ir = model(fx("echo_multiline_jwt"))
    c = controls(ir)
    assert c["POST /api/articles"] == c["GET /api/articles"] == [("authn", "echojwt.WithConfig", True)]
    assert c["GET /api/admin/stats"] == [("authn", "echojwt.JWT", False)]
    # a conditionally registered guard is never credited: those routes carry a conditional CWE-306 note
    assert cwe306(ir) == ["authentication on GET /api/articles depends on a conditionally registered control (echojwt.WithConfig)",
                          "authentication on POST /api/articles depends on a conditionally registered control (echojwt.WithConfig)"]


def test_chi_with_route_group_closures_braces_and_named_route():
    """go-java-cs#0: X.With(mw).Route/Group(func..), a "{" string in an inline handler, r.Route("/p", fn)."""
    ir = model(fx("chi_with_closure"))
    r = by_route(ir)
    assert set(r) == {"GET /admin/users", "POST /purge", "GET /api/brace", "GET /api/info", "GET /named/users", "GET /ping"}
    assert r["GET /admin/users"][1] == ["authn"]
    assert r["POST /purge"][1] == ["authz"]
    assert r["GET /api/info"][1] == [] and r["GET /ping"][1] == []
    assert not unmounted_gaps(ir)
    assert not [g for g in ir["gaps"] if "namedRoutes" in str(g.get("detail"))]


def test_net_http_submux_mounts():
    """go-java-cs#1: mux.Handle("/api/", http.StripPrefix("/api", requireAuth(api))), mux.Handle("/v2/", requireAuth(v2))
    and a sub-mux returned by a function."""
    idx, facts, cg, ir = analyze(fx("submux"))
    r = by_route(ir)
    assert set(r) == {"GET /api/items", "GET /v2/orders", "GET /admin/stats"}
    assert r["GET /api/items"][1] == r["GET /v2/orders"][1] == r["GET /admin/stats"][1] == ["authn"]
    assert cwe306(ir) == []
    mounts = {(m["parent"].split(":")[-1], m["prefix"], m["child_local"].split(":")[-1]) for m in facts.by_kind("router_mount")}
    assert {("mux", "/api", "api"), ("mux", "", "v2")} <= mounts


def test_gorilla_path_prefix_handler_submux():
    ir = model(fx("gorilla_submux"))
    r = by_route(ir)
    assert set(r) == {"GET /health", "GET /api/items"}
    assert r["GET /api/items"][1] == ["authn"] and r["GET /health"][1] == []


def test_echo_route_middleware_follows_the_handler():
    """go-java-cs#6: echo e.GET(path, h, m...) puts the handler first."""
    idx, facts, cg, ir = analyze(fx("echo_route_mw"))
    eps = {(e["method"], e["path"]): e for e in facts.by_kind("entry_point")}
    assert eps[("GET", "/orders")]["handler_ref"] == "listOrders"
    assert eps[("POST", "/login")]["handler_ref"] == "login"
    assert eps[("GET", "/me")]["handler_ref"] == "getUser"
    assert eps[("GET", "/items")]["handler_ref"] == "listItems"
    assert not [c for c in facts.by_kind("control") if c["name"] == "getUser"]
    c = controls(ir)
    assert c["GET /orders"] == [("authn", "requireAuth", False)]
    assert c["POST /login"] == [("rate_limit", "middleware.RateLimiter", False)]
    assert c["GET /me"] == [] and c["GET /plain"] == []
    assert c["GET /api/items"] == [("authn", "requireAuth", False)]
    assert by_route(ir)["GET /orders"][2] == ["Postgres: orders"]
    assert "no authentication control detected on GET /me" in cwe306(ir)
    assert "no authentication control detected on GET /orders" not in cwe306(ir)


def test_sql_with_request_context_and_sqlx_methods():
    """go-java-cs#10: r.Context() and other context expressions, sqlx Must*/x/*Context forms, a variable-held statement."""
    r = by_route(model(fx("sql_ctx")))
    assert r["ANY /articles"][2] == ["Postgres: articles"]
    assert r["ANY /orders"][2] == ["Postgres: orders"]
    assert r["ANY /touch"][2] == ["Postgres: users"]
    assert r["ANY /invoices"][2] == ["Postgres: invoices"]
    assert r["ANY /payments"][2] == ["Postgres: payments"]
    assert r["ANY /logout"][2] == ["Postgres: sessions"]
    assert r["ANY /audit"][2] == ["Postgres: audit"]
    idx, facts, cg, ir = analyze(fx("sql_ctx"))
    ops = {(f["evidence"][0]["start_line"], f["operation"], f["logical_name"]) for f in facts.by_kind("store_access") if f.get("method") == "sql"}
    assert {(31, "read", "articles"), (36, "write", "orders"), (41, "write", "users"), (45, "read", "invoices"),
            (51, "read", "payments"), (57, "write", "sessions"), (65, "write", "audit")} <= ops


def test_sql_edge_cases_do_not_regress():
    idx, facts, cg, ir = analyze(fx("sql_edge"))
    ops = {(f["evidence"][0]["start_line"], f["operation"], f["logical_name"]) for f in facts.by_kind("store_access") if f.get("method") == "sql"}
    assert ops == {(23, "write", "widgets"), (30, "read", "gadgets")}


def test_outbound_http_urls_from_env_and_variables():
    """go-java-cs#11 (Go): non-literal URLs resolve through env vars, struct fields and Sprintf; never dropped."""
    idx, facts, cg, ir = analyze(fx("http_env"))
    hosts = {f["host"] for f in facts.by_kind("outbound_call") if f["package"] == "net/http"}
    assert hosts == {"env:PAYMENTS_URL", "env:INVENTORY_API_URL", "env:REFUNDS_URL"}
    reaches = by_route(ir)["ANY /pay"][2]
    assert "Service at $PAYMENTS_URL" in reaches and "Service at $REFUNDS_URL" in reaches


def test_outbound_http_literal_with_method_constant_and_custom_client(tmp_path):
    (tmp_path / "go.mod").write_text("module x\n\ngo 1.22\n")
    (tmp_path / "main.go").write_text('package main\n\nimport "net/http"\n\nvar client = &http.Client{}\n\n'
                                      'func h(w http.ResponseWriter, r *http.Request) {\n'
                                      '\treq, _ := http.NewRequest(http.MethodGet, "https://a.example.com/x", nil)\n'
                                      '\tclient.Do(req)\n\tclient.Get("https://b.example.com/y")\n\tc.Get("k")\n}\n\n'
                                      'func main() { http.HandleFunc("/h", h); http.ListenAndServe(":8080", nil) }\n')
    idx, facts, cg, ir = analyze(str(tmp_path))
    assert sorted(f["host"] for f in facts.by_kind("outbound_call")) == ["a.example.com", "b.example.com"]


def test_chi_mount_of_router_returned_by_a_method():
    """coverage-real#0: r.Mount("/admin", adminAPI.Router()) inside a Group with auth middleware."""
    ir = model(fx("chi_mount"))
    c = controls(ir)
    assert set(c) == {"GET /admin", "DELETE /admin/users/{id}", "GET /healthz"}
    assert c["GET /admin"] == c["DELETE /admin/users/{id}"] == [("authn", "RequireAuth", False)]
    assert c["GET /healthz"] == []
    assert cwe306(ir) == []


def test_router_factories_and_receiver_register_methods():
    """coverage-real#12: r := router.New() (a project factory), h.Register(r.Group("/api")), chi Mount of res.Router()."""
    idx, facts, cg, ir = analyze(fx("echo_factory"))
    assert set(by_route(ir)) == {"GET /api/user", "GET /health"}
    assert not unmounted_gaps(ir)
    assert [a for a in facts.by_kind("app") if a["file"] == "main.go"]
    ir = model(fx("chi_factory"))
    assert set(by_route(ir)) == {"POST /auth/login"}
    assert not unmounted_gaps(ir)


def test_chi_mount_of_factory_variable_and_with():
    """coverage-real#0/#12: sub := adminRouter(); r.With(mw).Mount("/admin", sub), and a factory mounted in a Group."""
    ir = model(fx("chi_mount_alias"))
    c = controls(ir)
    assert set(c) == {"GET /admin/users", "GET /admin2/things", "GET /ping"}
    assert c["GET /admin/users"] == c["GET /admin2/things"] == [("authn", "requireAuth", False)]
    assert c["GET /ping"] == []
    assert not unmounted_gaps(ir)
