"""Round 13, second hold-out (koa-ts-rest): koa-swagger-decorator routers, its swagger documentation routes and
koa-unless path exemptions, replayed on minimal fixtures (tests/fixtures13/holdout2/koa-*), each with a near-miss
that must not trigger."""
import os
from code2design.pipeline import analyze

FX = os.path.join(os.path.dirname(__file__), "fixtures13", "holdout2")


def run(name):
    idx, facts, cg, ir = analyze(os.path.join(FX, name))
    ctl = {c["id"]: c for c in ir["controls"]}
    return {f"{e['method']} {e['path']}": dict(controls=[(ctl[c]["kind"], bool(ctl[c].get("conditional"))) for c in e["controls"]],
                                                infra=bool(e.get("infrastructure")))
            for e in ir["entry_points"]}


# ---- cause 6: `new SwaggerRouter()` from koa-swagger-decorator is a koa-router (it extends it)
def test_swagger_router_constructor_is_a_koa_router():
    eps = run("koa-swagger-router-ctor")
    assert eps == {"GET /users": dict(controls=[("authn", False)], infra=False)}


def test_swagger_router_through_namespace_import_keeps_prefix_and_del_alias():
    eps = run("koa-swagger-router-options")
    assert eps["GET /api/users"]["controls"] == [("authn", False)]           # unless({ method: 'OPTIONS' }) does not skip GET
    assert eps["DELETE /api/users/{id}"]["controls"] == [("authn", False)]


def test_near_miss_project_class_named_swagger_router_is_not_a_router():
    assert run("koa-near-swagger-router-local") == {}


# ---- cause 20: router.swagger(opts) registers the JSON and HTML documentation routes; koa-unless exempts paths
def test_swagger_call_registers_default_doc_routes_exempted_by_unless():
    eps = run("koa-swagger-default-endpoints")
    assert eps["GET /swagger-json"] == dict(controls=[], infra=True)          # jwt().unless({ path: [/^\/swagger-/] })
    assert eps["GET /swagger-html"] == dict(controls=[], infra=True)
    assert eps["GET /users"] == dict(controls=[("authn", False)], infra=False)


def test_swagger_endpoint_options_and_router_prefix():
    eps = run("koa-swagger-router-options")
    assert eps["GET /api/docs"] == dict(controls=[], infra=True)              # exact string in unless.path
    assert eps["GET /api/docs.json"] == dict(controls=[("authn", False)], infra=True)
    assert "GET /swagger-json" not in eps and "GET /api/swagger-json" not in eps


def test_near_miss_swagger_on_unwrapped_router_and_non_matching_unless():
    eps = run("koa-near-swagger-unwrapped")
    assert eps == {"GET /users": dict(controls=[("authn", False)], infra=False)}   # '/user' is exact, /^\/public\// does not match


# ---- cause 20 (verifier): SwaggerRouter.swagger() runs Object.assign(options, this.swaggerOpts), so the
# constructor's second argument overrides the endpoints passed to swagger()
def test_swagger_constructor_swagger_opts_override_endpoints():
    eps = run("koa-swagger-ctor-swaggeropts")
    assert eps["GET /api/docs"] == dict(controls=[], infra=True)
    assert eps["GET /api/docs.json"] == dict(controls=[], infra=True)
    assert "GET /api/swagger-html" not in eps and "GET /api/swagger-json" not in eps


def test_swagger_constructor_non_literal_swagger_opts_is_unresolved():
    eps = run("koa-swagger-ctor-opaque")
    assert "GET /swagger-html" not in eps and "GET /spec.json" not in eps and "GET /swagger-json" not in eps
    assert "GET /ping" in eps
    gaps = analyze(os.path.join(FX, "koa-swagger-ctor-opaque"))[3]["gaps"]
    assert sum("koa-swagger-decorator" in g["detail"] for g in gaps) == 2


def test_near_miss_constructor_swagger_opts_without_endpoints_keep_swagger_argument():
    eps = run("koa-near-swagger-ctor-noendpoints")
    assert eps["GET /api/spec.json"] == dict(controls=[], infra=True)
    assert eps["GET /api/swagger-html"] == dict(controls=[], infra=True)
    assert "GET /api/swagger-json" not in eps
