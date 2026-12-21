"""Round 10: findings of the v0.10 review, each replayed on the reviewer's fixture (tests/fixtures10)."""
import os
import pytest
from code2design.pipeline import analyze

FX = os.path.join(os.path.dirname(__file__), "fixtures10")


def routes(name):
    idx, facts, cg, ir = analyze(os.path.join(FX, name))
    names = {x["id"]: x["name"] for k in ("processes", "entities", "stores") for x in ir[k]}
    ctl = {c["id"]: c for c in ir["controls"]}
    return {f"{e['method']} {e['path']}": ([(ctl[c]["kind"], bool(ctl[c].get("conditional"))) for c in e["controls"]], sorted(names[x] for x in e["reaches"]))
            for e in ir["entry_points"]}, facts


@pytest.mark.parametrize("name,route", [("w1", "POST /sms"), ("w3", "POST /login"), ("w8", "GET /me"), ("p1", "POST /feedback"), ("p3", "POST /transfer")])
def test_lookalike_calls_are_not_signature_checks(name, route):
    """A body validator, password hashing, jwt.verify, form.is_valid and a CSRF comparison in a file that uses an SDK."""
    assert routes(name)[0][route][0] == []


@pytest.mark.parametrize("name,route", [("w2", "POST /twilio"), ("w7", "POST /hook"), ("p6", "POST /voice")])
def test_a_check_that_only_logs_is_signing_only(name, route):
    assert [k for k, _c in routes(name)[0][route][0]] == ["signing"]


@pytest.mark.parametrize("name,route", [("w4", "POST /shopify"), ("w5", "POST /gh"), ("p4", "POST /voice")])
def test_documented_verifier_idioms_are_enforced(name, route):
    """const { valid } = await validate(); if (!(await verify())); valid = validate() ... if valid: else: abort."""
    assert "authn" in [k for k, _c in routes(name)[0][route][0]]


def test_knex_write_through_a_query_variable_is_kept():
    facts = routes("kx1")[1]
    assert any(a["operation"] == "write" and a.get("logical_name") == "articles" for a in facts.by_kind("store_access"))


def test_skipper_exception_belongs_to_its_own_method():
    r = routes("goS2")[0]
    assert r["OPTIONS /api/articles/feed"][0] == [("authn", True)]
    assert r["GET /api/articles/feed"][0] == [("authn", False)]


def test_signals_follow_django_semantics():
    assert "SQLite: app_audit" in routes("sg1")[0]["ANY /d"][1]                  # post_delete on a queryset delete
    r = routes("sg2")[0]
    assert "SQLite: app_audit" in r["ANY /c"][1]
    assert "SQLite: app_audit" not in r["ANY /u"][1] and "SQLite: app_audit" not in r["ANY /d"][1]    # update() and delete() send no save signal
    assert routes("sg4")[0]["ANY /c"][1] == ["SQLite: app_profile", "SQLite: app_user"]             # async def receiver
    assert "SQLite: app_audit" in routes("sh2")[0]["ANY /c"][1]                  # signature over several lines


def test_serializer_save_follows_the_variable_and_same_named_schemas_terminate():
    assert routes("se1")[0]["POST /a"][1] == []
    routes("hang")                       # two schema classes with one name used to loop forever


def test_provided_routes_follow_the_libraries():
    assert not [k for k in routes("s5")[0] if "static" in k]                    # static_folder=None after a nested call
    assert not [k for k in routes("goA")[0] if "pprof" in k]                    # the importing program serves its own mux
    assert {"GET /debug/pprof/*", "GET /debug/vars"} <= set(routes("goB")[0])   # http.Server without a Handler
    assert "GET /dev/pprof/*" in routes("goC")[0]
    assert "ANY /admin/debug/*" in routes("goD")[0]
    assert {"GET /docs", "GET /api/v1/docs", "GET /api/v1/openapi.json"} <= set(routes("f2")[0])    # mounted sub-application
    assert set(routes("f4")[0]) == {"GET /x"}                                   # FastAPI(**kwargs)
    assert not [k for k in routes("f5")[0] if "internal" in k]                  # a constant defined twice is not guessed
    assert routes("j1")[0] == {}                                                # commented-out dependency
    assert set(routes("j2")[0]) == {"ANY /db/*"}                                # enabled: False / True, custom console path


def test_graphql_reach_only_covers_imported_resolver_files():
    assert routes("gq2")[0]["POST /graphql"][1] == ["Postgres: users"]
