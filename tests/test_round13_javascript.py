"""Round 13: JavaScript findings of the v0.11 review (javascript-1 .. javascript-7), replayed on minimal copies of
the reviewer's fixtures (tests/fixtures13/javascript/<finding-id>)."""
import os
from code2design.pipeline import analyze

FX = os.path.join(os.path.dirname(__file__), "fixtures13", "javascript")


def run(name):
    idx, facts, cg, ir = analyze(os.path.join(FX, name))
    names = {x["id"]: x["name"] for k in ("processes", "entities", "stores") for x in ir[k]}
    ctl = {c["id"]: c for c in ir["controls"]}
    r = {f"{e['method']} {e['path']}": ([ctl[c]["kind"] for c in e["controls"]], sorted(names[x] for x in e["reaches"]))
         for e in ir["entry_points"]}
    return r, facts, ir


def test_javascript_1_loopback_default_does_not_replace_the_env_var():
    r, facts, _ir = run("javascript-1")
    hosts = {f["host"] for f in facts.by_kind("outbound_call") if f["file"].startswith("orders/")}
    assert hosts == {"env:PAYMENTS_URL", "env:INVENTORY_URL"}
    assert r["POST /orders"][1] and r["GET /stock/{sku}"][1]           # each reaches a target
    assert "Service at $INVENTORY_URL" in r["GET /stock/{sku}"][1]


def test_javascript_2_exported_http_helper_considers_callers_in_other_files():
    r, _facts, ir = run("javascript-2")
    assert "api.github.com" not in r["POST /pay"][1]
    assert r["POST /pay"][1] in (["Unresolved HTTP target"], ["api.stripe.com"])


def test_javascript_3_typed_app_parameter_given_a_mounted_sub_app_keeps_its_auth():
    r, facts, _ir = run("javascript-3")
    # round 14 (javascript-diff-7): the sub-app is served under its mount path
    assert r["GET /admin/dashboard"][0] == ["authn"]
    assert r["POST /admin/users/{id}/ban"][0] == ["authn"]
    assert r["GET /"][0] == []


def test_javascript_4_two_router_factories_in_one_file_keep_their_own_prefix_and_auth():
    r, facts, _ir = run("javascript-4")
    assert set(r) == {"GET /api/products", "GET /api/health", "DELETE /api/admin/products/{id}", "GET /api/admin/users"}
    assert r["DELETE /api/admin/products/{id}"][0] == ["authn"]
    assert r["GET /api/admin/users"][0] == ["authn"]
    assert r["GET /api/products"][0] == [] and r["GET /api/health"][0] == []


def test_javascript_5_middleware_factory_next_to_a_router_factory_is_not_a_mount():
    r, facts, _ir = run("javascript-5")
    assert "GET /healthz" in r and "GET /api/healthz" not in r
    assert not [m for m in facts.by_kind("router_mount") if m["prefix"] == "/api"]
    assert r["GET /api/orders"][0] == ["authn"]


def test_javascript_6_router_factory_with_an_auth_like_name_is_mounted():
    r, _facts, _ir = run("javascript-6")
    assert "POST /oauth/signin" in r and "POST /signin" not in r
    assert "cors" in r["POST /oauth/signin"][0]
    assert "GET /api/users/me" in r


def test_javascript_7_di_model_alias_takes_the_odm_of_its_definition():
    r, _facts, ir = run("javascript-7")
    stores = [s["name"] for s in ir["stores"]]
    assert not [s for s in stores if s.startswith("MongoDB")]
    assert stores == ["DynamoDB: User"]
    assert r["GET /users/{id}"][1] == r["GET /direct/{id}"][1] == ["DynamoDB: User"]


def test_javascript_4_module_level_router_beside_a_factory_of_the_same_name_keeps_its_mount():
    # a module-level `router` and a factory that also builds a `router`: the factory's mount must not take the
    # module-level router over
    r, facts, _ir = run("javascript-4-module-router")
    assert r["GET /main/top"][0] == []
    assert r["GET /admin/secret"][0] == ["authn"]
    assert "GET /admin/top" not in r and "GET /main/secret" not in r


def test_javascript_7_model_on_an_imported_mongoose_connection_stays_mongodb():
    # db.model('Account', S) on a connection made by mongoose.createConnection in another module
    r, _facts, ir = run("javascript-7-imported-connection")
    assert r["GET /accounts/{id}"][1] == ["MongoDB: Account"]
    assert [s["name"] for s in ir["stores"]] == ["MongoDB: Account"]


def _tree(root, files):
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return str(root)


def test_javascript_1_env_var_set_only_to_loopback_keeps_the_loopback_default(tmp_path):
    """A React client whose API base URL is a compose build arg pointing at 127.0.0.1 calls its own backend (hold-out round 1)."""
    files = {
        "docker-compose.yml": "services:\n  client:\n    build:\n      context: client\n      args:\n        REACT_APP_API: http://127.0.0.1:8080/api\n",
        "client/package.json": '{"name":"client","dependencies":{"react":"18.0.0"}}\n',
        "client/src/api.js": "const BASE = process.env.REACT_APP_API || 'http://localhost:8080/api';\n"
                             "export function polls() { return fetch(BASE + '/polls'); }\n",
    }
    idx, facts, cg, ir = analyze(_tree(tmp_path / "a", files))
    assert not any(e["name"].startswith("Service at") for e in ir["entities"])
    files["docker-compose.yml"] = files["docker-compose.yml"].replace("http://127.0.0.1:8080/api", "https://api.example.com/api")
    idx, facts, cg, ir = analyze(_tree(tmp_path / "b", files))                        # near miss: deployed elsewhere
    assert any(f.get("host") in ("env:REACT_APP_API", "api.example.com") for f in facts.by_kind("outbound_call"))
