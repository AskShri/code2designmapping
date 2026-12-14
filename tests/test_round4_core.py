"""Round 4 regressions for the core (call graph, routing, synthesis, trace)."""
import os, shutil
from conftest import ROOT
from helpers import by_route
from code2design.pipeline import analyze
from code2design.diff import diff

FX = os.path.join(ROOT, "tests", "fixtures4", "core")
KINDS = ("processes", "entities", "stores", "boundaries", "flows", "entry_points", "controls", "weaknesses", "schemas", "assets", "threat_agents")
ROUTE_KINDS = ("entry_points", "processes", "flows", "weaknesses")


def fx(*parts):
    return os.path.join(FX, *parts)


def model(path, **kw):
    return analyze(path, **kw)[3]


def ids(ir, kinds=KINDS):
    return {n["id"] for k in kinds for n in ir[k]}


# ---------------------------------------------------------------- consistency#7: no display names in IDs
def test_ids_do_not_depend_on_the_model_name():
    a = model(fx("stable_ids", "single", "svc"), name="shop")
    b = model(fx("stable_ids", "single", "svc"), name="Shop API")
    assert len(a["entry_points"]) == 2
    assert ids(a) == ids(b)
    assert {p["name"] for p in a["processes"] if p["level"] == 0} == {"shop"}
    assert {p["name"] for p in b["processes"] if p["level"] == 0} == {"Shop API"}
    d = diff(a, b)[0]
    assert not d["added"] and not d["removed"]


def test_ids_do_not_depend_on_the_checkout_directory(tmp_path):
    one, two = tmp_path / "orig", tmp_path / "renamed-checkout-xyz"
    shutil.copytree(fx("stable_ids", "single", "svc"), one)
    shutil.copytree(fx("stable_ids", "single", "svc"), two)
    assert ids(model(str(one))) == ids(model(str(two)))


def test_adding_a_compose_file_changes_exposure_not_route_ids():
    a = model(fx("stable_ids", "single", "svc"), name="x")
    b = model(fx("stable_ids", "single_compose", "svc"), name="x")
    assert ids(a, ROUTE_KINDS) == ids(b, ROUTE_KINDS)
    assert {e["exposure"] for e in a["entry_points"]} == {"unknown"}
    assert {e["exposure"] for e in b["entry_points"]} == {"public"}
    assert [x["kind"] for x in a["boundaries"]] == ["repository"] and "container" in [x["kind"] for x in b["boundaries"]]


def test_renaming_a_compose_service_label_keeps_route_ids():
    a = model(fx("stable_ids", "multi_a", "shop"), name="x")
    b = model(fx("stable_ids", "multi_b", "shop"), name="x")
    assert sorted((e["method"], e["path"]) for e in a["entry_points"]) == [("GET", "/health"), ("GET", "/health"), ("POST", "/orders")]
    assert ids(a, ROUTE_KINDS) == ids(b, ROUTE_KINDS)
    assert {x["name"] for x in a["boundaries"]} >= {"container: api", "container: worker"}
    assert {x["name"] for x in b["boundaries"]} >= {"container: backend", "container: worker"}


# ---------------------------------------------------------------- consistency#8: handler identity is the function
def _handler_shape(path):
    ir = model(path, name="shared")
    procs = [p for p in ir["processes"] if p["identity"][1] == "handler"]
    assert len(procs) == 1, procs
    pid = procs[0]["id"]
    flows = sorted(f["id"] for f in ir["flows"] if pid in (f["source"], f["target"]))
    eps = {f"{e['method']} {e['path']}": (e["id"], e["process"]) for e in ir["entry_points"]}
    return ir, pid, flows, eps


def test_handler_process_id_survives_method_reorder_and_drop():
    base_ir, b_pid, b_flows, b_eps = _handler_shape(fx("handler_identity", "base"))
    re_ir, r_pid, r_flows, r_eps = _handler_shape(fx("handler_identity", "reorder"))
    dr_ir, d_pid, d_flows, d_eps = _handler_shape(fx("handler_identity", "drop_first"))
    assert b_pid == r_pid == d_pid
    assert b_flows == r_flows
    assert set(d_flows) <= set(b_flows) and len(d_flows) >= 2
    assert b_eps == r_eps
    assert set(d_eps) == {"DELETE /customers/{cid}"} and d_eps["DELETE /customers/{cid}"] == b_eps["DELETE /customers/{cid}"]
    d = diff(base_ir, re_ir)[0]
    assert not d["added"] and not d["removed"] and not d["changed"]
    d = diff(base_ir, dr_ir)[0]
    assert not d["added"] and sorted(k for k, _n in d["removed"]) == ["entry_points", "weaknesses"]   # the GET route and its CWE-306 row


def test_two_apps_with_the_same_route_keep_separate_handlers():
    ir = model(fx("handler_identity", "two_apps_same_route"), name="two")
    procs = {p["module"]: p for p in ir["processes"] if p["identity"][1] == "handler"}
    assert sorted(procs) == ["admin/app.py", "api/app.py"]
    r = {}
    names = {n["id"]: n["name"] for k in ("processes", "entities", "stores") for n in ir[k]}
    for e in ir["entry_points"]:
        r[ir["processes"] and next(p["module"] for p in ir["processes"] if p["id"] == e["process"])] = sorted(names[x] for x in e["reaches"])
    assert r == {"api/app.py": ["Redis: api:*"], "admin/app.py": ["SQLite: admins"]}


def test_inline_handler_ids_survive_line_shifts(tmp_path):
    # inline handlers are named by line in the call graph; that line must never reach an ID
    for name in ("express_mount_mw", "fastify_app", "gin_group_mw", "minimal_api"):
        src = os.path.join(ROOT, "tests", "fixtures2", name)
        base = model(src, name="x")
        moved = tmp_path / name
        shutil.copytree(src, moved)
        for dp, _, fns in os.walk(moved):
            for fn in fns:
                if fn.endswith((".py", ".ts", ".js", ".go", ".java", ".cs")):
                    p = os.path.join(dp, fn)
                    text = open(p).read()
                    open(p, "w").write("\n\n\n" + text.replace("\n\n", "\n\n\n"))
        assert ids(base) == ids(model(str(moved), name="x")), name


# ---------------------------------------------------------------- consistency#6: conditional controls are never credited
def test_conditional_authentication_is_not_credited():
    from code2design.trace import matrix_rows
    ir = model(fx("conditional_auth", "single"))
    ctl = {c["id"]: c for c in ir["controls"]}
    ep = next(e for e in ir["entry_points"] if (e["method"], e["path"]) == ("POST", "/users"))
    assert [ctl[c].get("conditional") for c in ep["controls"] if ctl[c]["kind"] == "authn"] == [True]
    inbound = next(f for f in ir["flows"] if f["target"] == ep["process"] and f["source"].startswith("ext:"))
    assert inbound["authentication"] == "unknown"
    w = [w for w in ir["weaknesses"] if w["kind"] == "unauthenticated_entry_point" and ep["id"] in w["applies_to"]]
    assert w and "conditionally registered" in w[0]["name"]
    assert not [a for a in ir["threat_agents"] if a["access"] == "authenticated"]
    anon = next(a for a in ir["threat_agents"] if a["access"] == "anonymous")
    assert "1 of them without a detected authentication control" in anon["rationale"]
    pii = next(a["id"] for a in ir["assets"] if a["data_classes"] == ["pii"])
    row = next(r for r in matrix_rows(ir) if r["agent_id"] == anon["id"] and r["asset_id"] == pii)
    assert row["control_status"] in ("MISSING", "WEAK") and not row["blocking_control_ids"]


def test_conditional_registration_does_not_taint_unconditional_one():
    ir = model(fx("conditional_auth", "merge"))
    ctl = {c["id"]: c for c in ir["controls"]}
    flows = {f["target"]: f for f in ir["flows"] if f["source"].startswith("ext:")}
    got = {e["path"]: ([bool(ctl[c].get("conditional")) for c in e["controls"]], flows[e["process"]]["authentication"]) for e in ir["entry_points"]}
    assert got == {"/admin/a": ([False], "credentials"), "/beta/b": ([True], "unknown")}
    assert [w["name"] for w in ir["weaknesses"]] == ["authentication on GET /beta/b depends on a conditionally registered control (requireAuth)"]


# ---------------------------------------------------------------- synthesis#11: one classifier rule for names
def test_field_and_secret_classifiers_agree():
    from code2design.model import classify_field, is_secret_name
    for n in ("ACCESS_TOKEN_EXPIRE_MINUTES", "EMAIL_RESET_TOKEN_EXPIRE_HOURS", "ALLOYDB_SECRET_NAME", "PASSWORD_MIN_LENGTH", "DB_PASSWORD_ARN"):
        assert classify_field(n) == "internal" and not is_secret_name(n), n
    assert classify_field("first_name") == "pii" and classify_field("tax_id") == "financial"
    for n in ("stripeToken", "paypal_token", "cardToken", "braintree_nonce"):
        assert classify_field(n) == "financial", n
    assert classify_field("SECRET_KEY") == "credential" and is_secret_name("SECRET_KEY")


def test_secret_references_and_payment_tokens_in_the_model():
    ir = model(fx("classifiers"))
    names = {a["name"] for a in ir["assets"]}
    assert not names & {"Secret ACCESS_TOKEN_EXPIRE_MINUTES", "Secret EMAIL_RESET_TOKEN_EXPIRE_HOURS", "Secret ALLOYDB_SECRET_NAME"}
    assert "Secret SECRET_KEY" in names
    procs = {p["id"]: p["name"] for p in ir["processes"]}
    by_name = {a["name"]: a for a in ir["assets"]}
    fin = {procs[p] for p in by_name["Financial data"]["processed_by"]}
    assert {"POST /api/stripe handler", "POST /api/orders handler"} <= fin
    cred = by_name.get("User credentials")
    assert cred is None or "POST /api/stripe handler" not in {procs[p] for p in cred["processed_by"]}


# ---------------------------------------------------------------- Go typing (coverage-real#2, synthesis#8, go-java-cs#8)
def test_go_method_call_uses_the_local_variable_type():
    idx, _facts, cg, ir = analyze(fx("go_local_receiver_many"))
    assert cg.calls[("main.go", "signUp")] == {("main.go", "userRequest.save")}
    assert by_route(ir)["POST /users"][2] == ["Postgres: User"]


def test_go_composite_literal_and_var_declarations():
    _idx, _facts, cg, ir = analyze(fx("go_local_receiver"))
    assert sorted(cg.calls[("main.go", "listTags")]) == [("repos.go", "Tags.Load")]
    r = by_route(ir)
    assert r["GET /tags"][2] == ["Postgres: tags"] and r["GET /tags2"][2] == ["Postgres: tags"]


def test_go_package_call_never_resolves_to_a_method():
    _idx, _facts, cg, _ir = analyze(fx("go_pkgcall"))
    assert cg.calls[("main.go", "main")] == {("store/s.go", "Load")}


def test_go_handler_on_a_struct_from_another_package():
    for name in ("go_layers", "go_layers_literal"):
        idx, _facts, cg, ir = analyze(fx(name))
        line = next(i + 1 for i, l in enumerate(idx.files["main.go"].lines) if "uh.List" in l)
        assert cg.resolve_ref(idx.files["main.go"], "uh.List", line) == ("handlers/user.go", "UserHandler.List"), name
        assert ("repo/user.go", "UserRepo.All") in cg.calls[("handlers/user.go", "UserHandler.List")]
        assert ("repo/user.go", "UserRepo.Insert") in cg.calls[("handlers/user.go", "UserHandler.Create")]
        r = by_route(ir)
        assert r["GET /users"][2] == ["SQL database: users"] and r["POST /users"][2] == ["SQL database: users"], name
        procs = {p["id"]: p for p in ir["processes"]}
        assert [procs[p]["module"] for p in r["GET /users"][0]["call_chain"]][1:] == ["repo/user.go"]


def test_go_one_line_struct_does_not_swallow_the_next_type():
    _idx, _facts, cg, ir = analyze(fx("go_struct_swallow"))
    assert by_route(ir)["GET /me"][2] == ["SQL database: users"]
    assert cg._go_field("", "Handler", "users") == ("", "UserStore")
    assert cg._go_field("", "Small", "users") is None


def test_go_constructor_chain_handler_reference():
    # needs the Go detector to keep `pkg.NewT(x).Method` as the handler reference
    idx, _facts, cg, _ir = analyze(fx("go_inline_ctor"))
    assert cg.resolve_ref(idx.files["main.go"], "handlers.NewUserHandler(uh).List", 16) == ("handlers/user.go", "UserHandler.List")


# ---------------------------------------------------------------- js-ts#8: class instances; coverage-real#10: require(...).member
def test_js_instance_controller_methods_are_resolved():
    idx, _facts, cg, ir = analyze(fx("js_instance"))
    r = by_route(ir)
    assert sorted(r) == ["GET /items", "GET /items/bound", "POST /items/audit"]
    assert r["GET /items"][2] == ["Postgres: items"]
    assert r["POST /items/audit"][2] == ["Postgres: audit_log"]
    assert cg.resolve_ref(idx.files["src/routes/items.js"], "controller.list", 5) == ("src/controllers/ItemController.js", "ItemController.list")
    assert cg.resolve_ref(idx.files["src/routes/items.js"], "controller.list.bind", 7) == ("src/controllers/ItemController.js", "ItemController.list")
    assert "Postgres (table unresolved)" not in {s["name"] for s in ir["stores"]}


def test_js_instance_variants():
    r = by_route(model(fx("js_instance_variants")))
    assert r["GET /v1"][2] == ["Postgres: t_items"]                         # method reference
    assert r["GET /v2"][2] == ["Postgres: t_items"]                         # arrow wrapper
    assert r["GET /v4"][2] == ["Postgres: t_orders"]                        # ESM named import
    assert "Postgres: t_stock" in r["GET /v5"][2]                           # function-local instance
    assert r["GET /v6"][2] == ["Postgres: t_stock"]                         # this.svc = new StockService()
    assert r["POST /v7"][2] == ["Postgres: t_audit"]                        # instance exported by a container module
    assert r["GET /v8"][2] == ["Postgres: t_local"]                         # class in the routes file
    assert r["GET /v9"][2] == ["Postgres: t_static"]                        # static method (unchanged)
    assert by_route(model(fx("js_instance_ts")))["GET /t1"][2] == ["Postgres: t_users"]


def test_instances_of_external_classes_and_shadowed_names_call_no_repo_code():
    _idx, _facts, cg, ir = analyze(fx("js_instance_external"))
    r = by_route(ir)
    assert r["GET /emit"][2] == []                                          # new EventEmitter(), not the repo's AuditBus subclass
    assert r["GET /ok"][2] == ["Postgres: secrets"]
    callers = {k for k, v in cg.calls.items() if ("src/Svc.js", "Svc.list") in v}
    assert all(cg.functions[k][0] == 10 for k in callers), callers          # `svc` is a parameter inside make()


def test_python_module_instance_methods_are_resolved():
    r = by_route(model(fx("py_instance")))
    assert r["GET /items"][2] == ["Postgres: items"] and r["GET /items2"][2] == ["Postgres: items"]


def test_require_member_handlers_resolve_to_their_controller():
    idx, _facts, cg, ir = analyze(fx("js_require_member"))
    app = idx.files["app.js"]
    assert cg.resolve_ref(app, "ctrl.list", 9) == ("controllers/users-controller.js", "list")
    assert cg.resolve_ref(app, "tctrl.list", 10) == ("controllers/tags-controller.js", "list")
    assert cg.resolve_ref(app, "ctrl.nothing", 9) is None                   # never another file's <module>
    r = by_route(ir)
    assert r["GET /b/users"][0]["process"] != r["GET /b/tags"][0]["process"]
    assert r["GET /b/users"][2] == r["GET /a/users"][2] == ["Postgres: users"]
    assert r["GET /b/tags"][2] == r["GET /a/tags"][2] == ["Postgres: tags"]


def test_unresolved_handler_reference_is_a_gap():
    ir = model(fx("js_instance"))
    assert any("'controller' of GET /items/bound" in g["detail"] for g in ir["gaps"])


# ---------------------------------------------------------------- consistency#10: path templates
def test_norm_path_catch_all_constraints_and_verbs():
    from code2design.model import norm_path as n
    cases = {"/files/{*slug}": "/files/{slug}", "/files/{**path}": "/files/{path}", "/{*path:nonfile}": "/{path}",
             "/code/{code:[A-Z]{3}}": "/code/{code}", "/d/{date:[0-9]{4}-[0-9]{2}}/x": "/d/{date}/x",
             "/v1/things:batchGet": "/v1/things:batchGet", "/items/{item_id}:publish": "/items/{item_id}:publish",
             "/a/:id/": "/a/{id}", "/flights/:from-:to": "/flights/{from}-{to}", "/plantae/:genus.:species": "/plantae/{genus}.{species}",
             "/files/*filepath": "/files/{filepath}", r"/user/:id(\d{3})": "/user/{id}", "/a/<int:id>": "/a/{id}", "/api/**": "/api/**", "/*": "*"}
    assert {k: n(k) for k in cases} == cases


def test_rule_patterns_with_catch_all_and_verbs_select_the_right_routes():
    from code2design.routing import Routing
    ep = {"router": "x", "method": "GET"}
    sel = lambda full, pat: Routing._selected({"routes": [("ANY", pat)]}, ep, full, "")   # noqa: E731
    assert sel("/api/items", "/api/items/**") and sel("/api/items/1/x", "/api/items/**") and not sel("/api/itemsx", "/api/items/**")
    assert sel("/files/a/b", "/files/{*path}") and not sel("/v1/things-export", "/v1/things:batchDelete")
    ir = model(fx("route_params"))
    ctl = {c["id"]: c for c in ir["controls"]}
    got = {f"{e['method']} {e['path']}": sorted((ctl[c]["kind"], ctl[c]["name"]) for c in e["controls"]) for e in ir["entry_points"]}
    assert set(got) == {"GET /files/{path}", "GET /files/code/{code}", "POST /v1/things:batchDelete", "GET /v1/things-export"}
    assert got["GET /files/{path}"] == [] and got["GET /files/code/{code}"] == []
    assert got["GET /v1/things-export"] == [("authn", "Spring Security authenticated(/**)")]
    assert [k for k, _n in got["POST /v1/things:batchDelete"]] == ["authz"]


# ---------------------------------------------------------------- synthesis#5, consistency#12: gRPC health and shared-handler names
def test_grpc_health_has_its_own_process_and_reaches_nothing():
    ir = model(fx("grpc_health"))
    procs = {p["id"]: p for p in ir["processes"]}
    names = {n["id"]: n["name"] for k in ("processes", "entities", "stores") for n in ir[k]}
    eps = {}
    for e in ir["entry_points"]:
        eps.setdefault(e["path"], []).append(e)
    assert len(eps["Health"]) == 3
    business = {procs[e["process"]]["module"]: e for k, v in eps.items() if k != "Health" for e in v}
    for h in eps["Health"]:
        assert h["reaches"] == [] and h.get("infrastructure")
        mod = procs[h["process"]]["module"]
        assert business[mod]["process"] != h["process"]
    assert names[eps["PaymentService"][0]["process"]] == "gRPC PaymentService handler"
    assert names[eps["CatalogService"][0]["process"]] == "gRPC CatalogService handler"
    assert [names[x] for x in eps["PaymentService"][0]["reaches"]] == ["Postgres: payments"]
    assert [names[x] for x in eps["CatalogService"][0]["reaches"]] == ["Postgres: products"]
    assert not any("grpc gRPC" in p["name"] or "(+1 routes)" in p["name"] for p in ir["processes"])


def test_shared_handler_is_named_after_one_of_its_own_routes():
    ir = model(fx("shared_handler_http"))
    p = next(p for p in ir["processes"] if p["identity"][1] == "handler")
    assert p["name"] == "POST /apple handler (+1 route)"
    ir = model(fx("grpc_health_go"))
    assert not any(p["name"].startswith(("grpc ", "gRPC Health handler (+")) for p in ir["processes"])


# ---------------------------------------------------------------- go-java-cs#7: lambdas belong to the function they are written in
def _lambda_check(name, expect):
    ir = model(fx(name))
    names = {x["id"]: x["name"] for k in ("processes", "stores", "entities") for x in ir[k]}
    stores = {s["id"] for s in ir["stores"]}
    eps = {f"{e['method']} {e['path']}": e for e in ir["entry_points"]}
    store_flows = {(names[f["source"]], names[f["target"]]) for f in ir["flows"] if f["source"] in stores or f["target"] in stores}
    for ep, (store, direct) in expect.items():
        assert store in {names[r] for r in eps[ep]["reaches"] if r in stores}, (name, ep)
        if direct:
            assert (store, f"{ep} handler") in store_flows, (name, ep)
    assert all(dst.endswith(" handler") or dst == "OrderService" for _src, dst in store_flows), store_flows
    return ir


def test_store_access_inside_lambdas_belongs_to_the_handler():
    ir = _lambda_check("lambda_java", {"GET /admin/same-line": ("SQL database: orders", True), "GET /admin/block": ("SQL database: orders", True),
                                       "GET /admin/via-service": ("SQL database: orders", False), "GET /admin/plain": ("SQL database: orders", True)})
    procs = {p["id"]: p["name"] for p in ir["processes"]}
    via = next(e for e in ir["entry_points"] if e["path"] == "/admin/via-service")
    assert any("OrderService" in procs[p] for p in via["call_chain"])
    _lambda_check("lambda_cs", {"GET /api/Customers/by-email/{email}": ("Postgres: Customer", True), "GET /api/Customers": ("Postgres: Customer", True)})
    _lambda_check("lambda_js", {"GET /a": ("Postgres: items", True), "GET /b": ("Postgres: items", True), "GET /c": ("Postgres: users", True)})


def test_handler_body_control_inside_a_callback():
    ir = model(fx("lambda_ctl"))
    ctl = {c["id"]: c for c in ir["controls"]}
    ep = next(e for e in ir["entry_points"] if (e["method"], e["path"]) == ("POST", "/a"))
    assert "input_validation" in [ctl[c]["kind"] for c in ep["controls"]]


# ---------------------------------------------------------------- synthesis#1: one route, two apps (or two files)
def test_same_route_in_two_apps_keeps_both_entry_points():
    for variant, node, py in (("services", "services/node-api/server.js", "services/py-api/app.py"), ("toplevel", "node-api/server.js", "py-api/app.py")):
        ir = model(fx("two_apps", variant), name="two")
        procs = {p["id"]: p for p in ir["processes"]}
        names = {n["id"]: n["name"] for k in ("processes", "entities", "stores") for n in ir[k]}
        ctl = {c["id"]: c["name"] for c in ir["controls"]}
        eps = {procs[e["process"]]["module"]: e for e in ir["entry_points"] if (e["method"], e["path"]) == ("GET", "/users")}
        assert sorted(eps) == sorted([node, py]), variant
        assert [ctl[c] for c in eps[node]["controls"]] == ["requireAuth"] and [names[x] for x in eps[node]["reaches"]] == ["Postgres: users"]
        assert eps[py]["controls"] == [] and [names[x] for x in eps[py]["reaches"]] == ["Redis"]
        for e in eps.values():
            assert len({x["path"] for x in e["evidence"]}) == 1
        assert [w["applies_to"] for w in ir["weaknesses"] if w["kind"] == "unauthenticated_entry_point"] == [[eps[py]["id"]]]


def test_same_route_in_two_files_of_one_app_is_not_hidden():
    ir = model(fx("two_apps", "sameunit"))
    eps = [e for e in ir["entry_points"] if (e["method"], e["path"]) == ("GET", "/users")]
    assert len(eps) == 2
    assert any(w["kind"] == "unauthenticated_entry_point" for w in ir["weaknesses"])


# ---------------------------------------------------------------- synthesis#0: same-line registration order
def test_middleware_after_the_router_in_one_mount_call_does_not_guard_it():
    from code2design.model import FactStore
    from code2design.routing import Routing

    def ev(line):
        return [{"path": "app.js", "start_line": line, "end_line": line, "detector": "t", "content_hash": "x"}]
    fs = FactStore()
    fs.add("router", "t", ev(1), file="app.js", local="app", own_prefix="", root=True)
    fs.add("router", "t", ev(2), file="app.js", local="pub", own_prefix="", root=False)
    fs.add("router", "t", ev(3), file="app.js", local="priv", own_prefix="", root=False)
    # app.use('/pub', pub, auth)            -> auth after the router argument
    fs.add("router_mount", "t", ev(5), file="app.js", parent="app", prefix="/pub", child_file="app.js", child_local="pub", pos=100)
    fs.add("control", "t", ev(5), file="app.js", control_kind="authn", name="auth", scope="router", router="app", path_prefix="/pub", pos=110)
    # app.use('/priv', auth, priv)          -> auth before the router argument
    fs.add("control", "t", ev(6), file="app.js", control_kind="authn", name="auth", scope="router", router="app", path_prefix="/priv", pos=200)
    fs.add("router_mount", "t", ev(6), file="app.js", parent="app", prefix="/priv", child_file="app.js", child_local="priv", pos=210)
    # without positions (other detectors), a same-line registration still counts as before
    fs.add("router_mount", "t", ev(7), file="app.js", parent="app", prefix="/old", child_file="app.js", child_local="old")
    fs.add("router", "t", ev(4), file="app.js", local="old", own_prefix="", root=False)
    fs.add("control", "t", ev(7), file="app.js", control_kind="authn", name="auth", scope="router", router="app", path_prefix="/old")
    r = Routing(fs, lambda p: None)
    got = {}
    for local, line in (("pub", 9), ("priv", 10), ("old", 11)):
        fid = fs.add("entry_point", "t", ev(line), file="app.js", protocol="http", method="GET", path="/x", router=local)
        full, ctls, _rooted = r.resolve(fs.get(fid))
        got[full] = [c["name"] for c in ctls]
    assert got == {"/pub/x": [], "/priv/x": ["auth"], "/old/x": ["auth"]}


# ---------------------------------------------------------------- synthesis#14: insider goals follow what the boundary holds
def test_insider_goals_follow_the_boundary_contents():
    ir = model(fx("insiders"))
    ins = {a["name"]: a for a in ir["threat_agents"] if a["access"] == "insider" and a.get("location")}
    assert sorted(ins) == ["Insider with access to container: api", "Insider with access to container: worker"]
    api, worker = ins["Insider with access to container: api"], ins["Insider with access to container: worker"]
    assert {"read data stores directly", "exfiltrate secrets"} <= set(api["goals"]) and api["confidence"] == 0.8
    assert not {"read data stores directly", "exfiltrate secrets"} & set(worker["goals"]) and worker["goals"] and worker["confidence"] < 0.8


# ---------------------------------------------------------------- synthesis#7: in-process flows follow real calls
def test_in_process_flows_follow_call_edges_not_transitive_reach():
    _idx, _facts, cg, ir = analyze(fx("inproc_layers"))
    names = {p["id"]: p["name"] for p in ir["processes"]}
    edges = {(names[f["source"]], names[f["target"]]) for f in ir["flows"] if f["protocol"] == "in_process"}
    assert {("POST /orders handler", "service"), ("service", "payments"), ("GET /orders/{id} handler", "service")} <= edges
    assert ("POST /orders handler", "payments") not in edges
    assert "helpers" not in names.values()
    r = by_route(ir)
    assert [names[p] for p in r["POST /orders"][0]["call_chain"]] == ["POST /orders handler", "service", "payments"]
    assert r["POST /orders"][2] == ["Postgres: orders", "api.stripe.com"]
    assert not [k for k in cg.functions if k[0] == "service.js" and k[1].startswith("<anon")]   # `function` keywords are not functions


# ---------------------------------------------------------------- synthesis#6: only the fields that reach a call travel with it
def _payloads(ir):
    els = {e["id"]: e["name"] for k in ("processes", "entities", "stores") for e in ir[k]}
    return els, {f"{els[f['source']]} -> {els[f['target']]}": (f.get("payload") or {}).get("data_classes", []) for f in ir["flows"]}


def test_request_fields_follow_call_arguments_to_exits():
    ir = model(fx("payload_fields"))
    els, dc = _payloads(ir)
    assert dc["HTTP client -> POST /login handler"] == ["credential", "pii"]
    assert dc["HTTP client -> POST /orders handler"] == ["financial", "pii"]
    assert "pii" in dc["POST /orders handler -> Postgres: orders"]
    assert dc["pay -> Stripe API"] == ["financial"]                         # only cardToken is passed to Stripe
    assert dc["mail -> SMTP mail relay"] == ["pii"]                         # the password is checked, never mailed
    assets = {a["name"]: sorted(els[x] for x in a["processed_by"]) for a in ir["assets"]}
    assert assets["User credentials"] == ["POST /login handler"]
    assert "pay" not in assets["Personal data (PII)"]


def test_inline_handlers_get_their_own_request_schema():
    ir = model(fx("payload_anon"))
    names = sorted(s["name"] for s in ir["schemas"] if s["name"].startswith("request fields"))
    assert names == ["request fields (POST /login)", "request fields (POST /orders)"]
    _els, dc = _payloads(ir)
    assert dc["HTTP client -> POST /orders handler"] == ["financial", "pii"] and dc["pay -> Stripe API"] == ["financial"]


def test_orders_example_sends_only_financial_data_to_stripe():
    from conftest import EXAMPLE
    _els, dc = _payloads(model(EXAMPLE, name="orders"))
    assert dc["stripe -> Stripe API"] == ["financial"]


# ---------------------------------------------------------------- consistency#13: one notation for control names
def test_control_names_use_one_notation():
    import re
    want = {"express": "requireAuth", "fastapi": "require_auth", "flask": "require_auth", "spring": "PreAuthorize", "aspnet": "Authorize"}
    for fw, name in want.items():
        ir = model(fx("control_names", fw))
        assert name in {c["name"] for c in ir["controls"]}, fw
        assert all(re.fullmatch(r"[A-Za-z_][\w.]*", c["name"]) for c in ir["controls"] if c.get("syntax")), fw
        flows = {f["target"]: f for f in ir["flows"] if f["source"].startswith("ext:")}
        ep = next(e for e in ir["entry_points"] if (e["method"], e["path"]) == ("GET", "/items"))
        assert flows[ep["process"]]["authentication"] != "none", fw


def test_control_policy_detail_is_kept_and_separates_controls():
    from code2design.model import normalize_control_name
    a = normalize_control_name({"name": "@PreAuthorize(hasRole('ADMIN'))"})
    assert (a["name"], a["detail"], a["syntax"]) == ("PreAuthorize", "hasRole('ADMIN')", "@PreAuthorize(hasRole('ADMIN'))")
    b = normalize_control_name({"name": '[Authorize(Roles = "Admin")]'})
    assert (b["name"], b["detail"]) == ("Authorize", 'Roles = "Admin"')
    assert normalize_control_name({"name": "Depends(get_current_user)"})["name"] == "get_current_user"
    assert normalize_control_name({"name": "Spring Security authenticated(/**)"})["name"] == "Spring Security authenticated(/**)"
    assert normalize_control_name({"name": "passport.authenticate"}) == {"name": "passport.authenticate"}


# ---------------------------------------------------------------- standards#1: distinct IaC databases stay distinct
def test_distinct_iac_databases_are_distinct_stores():
    ir = model(fx("iac_stores", "two_rds"))
    st = {s["logical_name"]: s for s in ir["stores"] if s["technology"] == "postgres"}
    assert sorted(st) == ["audit-db", "orders-db"]
    assert st["orders-db"]["encryption_at_rest"] == "no" and [e["start_line"] for e in st["orders-db"]["evidence"]] == [1]
    assert st["audit-db"]["encryption_at_rest"] == "yes" and [e["start_line"] for e in st["audit-db"]["evidence"]] == [8]
    for w in ir["weaknesses"]:
        assert st["audit-db"]["id"] not in w["applies_to"]
    ir2 = model(fx("iac_stores", "two_rds_with_code"))
    for ir_ in (ir, ir2):
        yes = {s["id"] for s in ir_["stores"] if s["encryption_at_rest"] == "yes"}
        assert not [w for w in ir_["weaknesses"] if w["kind"] == "unencrypted_data_store" and set(w["applies_to"]) & yes]
    code = next(s for s in ir2["stores"] if s.get("logical_name") == "orders")
    assert code["encryption_at_rest"] != "yes" and not [w for w in ir2["weaknesses"] if code["id"] in w["applies_to"]]


# ---------------------------------------------------------------- standards#6: TLS without verification is not encryption
def test_insecure_https_call_downgrades_its_link():
    ir = model(fx("tls_off"))
    by_ev = {}
    for f in ir["flows"]:
        for e in f["evidence"]:
            by_ev[f"{e['path']}:{e['start_line']}"] = f
    assert by_ev["client.py:9"]["encryption"] == "tls"                       # a verified call is unaffected
    # the detectors mark the insecure calls (pending: py.py verify=False, js.py rejectUnauthorized); synthesis must honour it
    idx, facts, cg, _ir = analyze(fx("tls_off"))
    from code2design.synth import Synth
    for f in facts.by_kind("outbound_call"):
        if f["file"] == "merge.py" and f["evidence"][0]["start_line"] == 5:
            f["insecure"] = True
    ir3 = Synth(idx, facts, cg, name="x").build()
    merged = next(f for f in ir3["flows"] if any(e["path"] == "merge.py" for e in f["evidence"]))
    assert merged["protocol"] == "https" and merged["encryption"] == "none"


# ---------------------------------------------------------------- standards#14: taxonomy precision
def test_weakness_taxonomy_avoids_pillars_and_credentials_spoof():
    from code2design.model import WEAKNESSES
    pillars = {"CWE-284", "CWE-693", "CWE-664", "CWE-682", "CWE-691", "CWE-697", "CWE-703", "CWE-707", "CWE-710", "CWE-435"}
    assert not {v[0] for v in WEAKNESSES.values()} & pillars
    assert WEAKNESSES["public_data_store"][0] == "CWE-668" and WEAKNESSES["unencrypted_data_store"][0] == "CWE-312"
    assert "S" in WEAKNESSES["plaintext_credentials"][2]


# ---------------------------------------------------------------- robustness#11: one-line bundles stay linear
def _one_line_bundle(out, n):
    os.makedirs(os.path.join(out, "public"), exist_ok=True)
    with open(os.path.join(out, "package.json"), "w") as fh:
        fh.write('{"name":"onelinebundle","dependencies":{"express":"4.18.2","joi":"17.9.0","pg":"8.11.0"}}\n')
    parts = ['const express=require("express")', 'const Joi=require("joi")', 'const {Pool}=require("pg")', 'const pool=new Pool()', 'const app=express()',
             'const userSchema=Joi.object({email:Joi.string(),password:Joi.string()})', 'const v=s=>(a,b,c)=>c()',
             'app.get("/users",function(a,b){pool.query("SELECT * FROM users").then(r=>b.json(r.rows))})',
             'app.post("/signup",v(userSchema),function(a,b){b.send("ok")})']
    parts += [f'app.get("/r{i}",function(a,b){{b.send({i})}})' for i in range(n)] + ["app.listen(3000)"]
    with open(os.path.join(out, "public", "app.js"), "w") as fh:
        fh.write(";".join(parts) + ";\n")


def test_one_line_bundle_with_many_routes_is_fast(tmp_path):
    import time
    times = {}
    for n in (800, 1600):
        _one_line_bundle(str(tmp_path / str(n)), n)
        t = time.perf_counter()
        ir = model(str(tmp_path / str(n)))
        times[n] = time.perf_counter() - t
        assert len(ir["entry_points"]) == n + 2
    assert times[1600] < 4.0 and times[1600] < 3.5 * max(times[800], 0.05)


def test_split_lines_matches_tree_sitter_rows():
    from code2design.model import split_lines
    assert split_lines("a\fb\nc\r\nd\n") == ["a\fb", "c", "d"]
    assert split_lines("") == [""] and split_lines("x") == ["x"] and split_lines("x y\n") == ["x y"]
