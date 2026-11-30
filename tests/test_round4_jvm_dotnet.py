"""Round 4 review findings for the Java and C# detectors (docs/review-findings.md)."""
import os
from conftest import ROOT
from helpers import model, by_route
from code2design.pipeline import analyze

FX = os.path.join(ROOT, "tests", "fixtures4", "jvm")


def fx(name):
    return os.path.join(FX, name)


def unauthenticated(ir):
    return {w["name"].split(" on ", 1)[1] for w in ir["weaknesses"] if w["kind"] == "unauthenticated_entry_point"}


def flows(ir):
    names = {n["id"]: n["name"] for k in ("processes", "entities", "stores") for n in ir[k]}
    return {(names.get(f["source"]), names.get(f["target"]), f.get("purpose") or "") for f in ir["flows"]}


def controls(ir, route):
    ctl = {c["id"]: c for c in ir["controls"]}
    e = next(e for e in ir["entry_points"] if f"{e['method']} {e['path']}" == route)
    return [(ctl[c]["kind"], ctl[c]["name"]) for c in e["controls"]]


# ---------------------------------------------------------------- Java

def test_spring_non_enforcing_method_security_is_not_a_control():          # consistency#5
    ir = model(fx("spring_permit_all"))
    r = by_route(ir)
    open_routes = ["GET /api/items/{itemId}", "POST /api/items",           # class-level @PreAuthorize("permitAll()")
                   "GET /api/admin/terms",                                 # method-level permitAll() replaces class-level hasRole
                   "GET /api/misc/anon", "GET /api/misc/true", "GET /api/misc/open"]
    for route in open_routes:
        assert r[route][1] == [], route
    assert r["GET /api/admin/stats"][1] == ["authz"]
    assert r["GET /api/misc/roles"][1] == ["authz"]
    assert r["GET /api/misc/authed"][1] == ["authz"]
    assert unauthenticated(ir) == set(open_routes)
    auth = {f["target"]: f["authentication"] for f in ir["flows"] if f["source"].startswith("ext:")}
    assert all(auth[r[x][0]["process"]] == "none" for x in open_routes)


def test_spring_method_permit_all_does_not_lift_the_filter_chain():
    ir = model(fx("spring_permit_all_chain"))
    r = by_route(ir)
    assert r["GET /api/reports/all"][1] == ["authz", "authn"]
    assert r["GET /api/reports/mine"][1] == ["authn"]       # class-level hasRole lifted, anyRequest().authenticated() kept
    assert unauthenticated(ir) == set()


def test_feign_clients_are_outbound_and_field_value_secrets_are_found():   # go-java-cs#3
    idx, facts, _cg, ir = analyze(fx("spring_feign"))
    assert {(e["method"], e["path"]) for e in ir["entry_points"]} == {("GET", "/orders/{id}")}
    assert not any("Client" in f["local"] for f in facts.by_kind("router"))
    feign = [f for f in facts.by_kind("outbound_call") if f.get("package") == "feign"]
    assert any(f["host"] == "inventory.example.com" and f["protocol"] == "https" and f["file"].endswith("InventoryClient.java") for f in feign)
    assert any(f["host"] == "svc:payments" and f["file"].endswith("PaymentsClient.java") for f in feign)
    assert any(e["name"] == "inventory.example.com" for e in ir["entities"])
    assert any(e["name"] == "payments service" for e in ir["entities"])
    assert {f["name"] for f in facts.by_kind("config_value") if f["data_class"] == "secret"} == {"app.jwt.secret", "stripe.api-key", "db.password"}
    assets = {a["name"] for a in ir.get("assets", [])}
    assert {"Secret app.jwt.secret", "Secret stripe.api-key"} <= assets


def test_spring_interface_routes_use_the_implementation():                 # go-java-cs#12
    idx, facts, _cg, ir = analyze(fx("spring_iface"))
    fl = flows(ir)
    assert ("Postgres: orders", "GET /api/orders/{id} handler", "findById") in fl
    assert ("POST /api/orders handler", "Postgres: orders", "save") in fl
    assert not any("OrderController" in (s, t) for s, t, _p in fl)
    r = by_route(ir)
    for route in ("GET /api/orders/{id}", "POST /api/orders"):
        assert ("authz", "@PreAuthorize") in controls(ir, route)
        assert "Postgres: orders" in r[route][2]
    assert not any("/api/orders" in w for w in unauthenticated(ir))
    # @Query / @Modifying decide read or write before the method name
    assert ("Postgres: orders", "GET /admin/search handler", "byEmail") in fl
    assert ("POST /admin/reset handler", "Postgres: orders", "findAndReset") in fl
    # a Feign interface with a fallback implementation stays an outbound client
    assert set(r) == {"GET /api/orders/{id}", "POST /api/orders", "GET /admin/search", "POST /admin/reset"}
    assert not any(e["router"].startswith("InventoryFallback") for e in facts.by_kind("entry_point"))
    assert any(f.get("package") == "feign" and f["host"] == "inventory.example.com" for f in facts.by_kind("outbound_call"))


def test_jaxrs_resources():                                                # go-java-cs#13
    ir = model(fx("jaxrs"))
    r = by_route(ir)
    assert set(r) == {"GET /api/items", "GET /api/items/{id}", "POST /api/items", "DELETE /api/items/{id}"}
    assert ("authz", "@RolesAllowed") in controls(ir, "POST /api/items")
    assert ("authz", "@RolesAllowed") in controls(ir, "DELETE /api/items/{id}")
    assert r["GET /api/items"][1] == [] and r["GET /api/items/{id}"][1] == []
    assert [s["name"] for s in ir["stores"]] == ["SQL database: items"]
    fl = flows(ir)
    assert ("POST /api/items handler", "SQL database: items", "persist") in fl
    assert ("SQL database: items", "GET /api/items/{id} handler", "find") in fl


def test_webflux_functional_routes():
    idx, facts, _cg, ir = analyze(fx("webflux_fn"))
    r = by_route(ir)
    assert set(r) == {"GET /public/products", "POST /public/products", "GET /orders/{id}"}
    ep = next(e for e in facts.by_kind("entry_point") if e["path"] == "/public/products" and e["method"] == "GET")
    assert ep["handler_symbol"] == "ProductHandler.list"
    fl = flows(ir)
    assert ("SQL database: products", "GET /public/products handler", "queryForList") in fl
    assert ("POST /public/products handler", "SQL database: products", "update") in fl


def test_functional_route_nest_is_reported(tmp_path):
    (tmp_path / "R.java").write_text(
        "import org.springframework.web.reactive.function.server.RouterFunction;\n"
        "public class R {\n  RouterFunction<?> r(H h) {\n    return nest(path(\"/v1\"), route(GET(\"/a\"), h::a));\n  }\n}\n")
    ir = analyze(str(tmp_path))[3]
    assert "GET /a" in by_route(ir)
    assert any("nest()" in (g.get("detail") or "") for g in ir["gaps"])


def test_mybatis_mappers():                                                # coverage-real#9
    idx, facts, _cg, ir = analyze(fx("mybatis"))
    assert sorted(s["name"] for s in ir["stores"]) == ["Postgres: orders", "Postgres: users"]
    fl = flows(ir)
    assert ("Postgres: users", "GET /users/{id} handler", "findById") in fl
    assert ("POST /users handler", "Postgres: users", "insert") in fl
    assert ("Postgres: orders", "GET /orders handler", "findAll") in fl     # from mapper/OrderMapper.xml
    acc = {f["method"]: f["operation"] for f in facts.by_kind("store_access") if f.get("package") == "mybatis"}
    assert acc == {"findById": "read", "insert": "write", "findAll": "read"}


def test_spring_security_role_rules_are_authz(tmp_path):                   # go-java-cs#14 (Java side)
    assert by_route(model(fx("spring_sec_fallback")))["GET /admin/stats"][1] == ["authz"]
    # a matcher the rule parser cannot read falls back to one control per idiom
    (tmp_path / "pom.xml").write_text("<project><dependencies><dependency><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>")
    (tmp_path / "Sec.java").write_text(
        "import org.springframework.security.config.annotation.web.builders.HttpSecurity;\n"
        "public class Sec {\n  void chain(HttpSecurity http) throws Exception {\n"
        "    http.authorizeHttpRequests(a -> a.requestMatchers(m(n(o(\"/admin/**\")))).hasRole(\"ADMIN\"));\n  }\n}\n")
    (tmp_path / "C.java").write_text("import org.springframework.web.bind.annotation.*;\n@RestController\npublic class C {\n"
                                     "  @GetMapping(\"/admin/x\")\n  public String x() { return \"\"; }\n}\n")
    assert by_route(analyze(str(tmp_path))[3])["GET /admin/x"][1] == ["authz"]
