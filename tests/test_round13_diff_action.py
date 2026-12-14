"""Round 13: findings of the v0.11 review of the PR questions (code2design.diff) and the action docs,
each replayed on a minimal copy of the reviewer's base/head fixture (tests/fixtures13/diff-action)."""
import os
import re
import pytest
from code2design.pipeline import analyze
from code2design import diff as D

FX = os.path.join(os.path.dirname(__file__), "fixtures13", "diff-action")
ROOT = os.path.dirname(os.path.dirname(__file__))
_cache = {}


def models(name):
    if name not in _cache:
        _cache[name] = tuple(analyze(os.path.join(FX, name, side), name="x")[3] for side in ("base", "head"))
    return _cache[name]


def ranked(name):
    """Every question with its number, uncapped."""
    base, head = models(name)
    old = D.MAX_QUESTIONS
    D.MAX_QUESTIONS = 1000
    try:
        return D.questions(base, head)
    finally:
        D.MAX_QUESTIONS = old


def test_1_unauthenticated_entry_point_without_descriptor_is_asked():
    """A plain Flask app, no compose file: the route's exposure is unknown, it is still asked about, one rank lower."""
    q = ranked("diff-action-1")
    hit = [x for x in q if "New entry point `POST /users` can be called without authentication" in x]
    assert hit and "exposure is unknown" in hit[0]
    assert q.index(hit[0]) == 0


def test_1_public_unauthenticated_entry_point_has_no_unknown_note():
    q = ranked("diff-action-4")
    hit = [x for x in q if "New entry point `POST /users` can be called without authentication" in x]
    assert hit and "exposure is unknown" not in hit[0] and hit[0].startswith("1. ")


def test_2_high_weakness_is_listed_and_cut_line_is_honest():
    """Adding a compose file to a 13-route app: the new high weakness must be listed within the twelve."""
    base, head = models("diff-action-2")
    q = D.questions(base, head)
    assert any("New weakness: POSTGRES_PASSWORD" in x for x in q[:D.MAX_QUESTIONS])
    assert not any("lower priority" in x for x in q)


def test_2_cut_line_drops_lower_priority_wording_on_equal_rank():
    """When the dropped questions share the last listed rank, the trailer does not call them lower priority."""
    # round 14 (javascript-diff-9): new unauthenticated routes are now one grouped question, so the cut line is
    # exercised with new data stores (one question each)
    st = lambda i: {"id": f"st:{i:02d}", "name": f"Postgres: t{i:02d}", "data_classes": []}  # noqa: E731
    head = {"stores": [st(i) for i in range(D.MAX_QUESTIONS + 2)]}
    q = D.questions({}, head)
    assert q[-1].strip() == "2 more questions are not listed."


def test_3_unknown_to_public_is_one_grouped_low_rank_question():
    q = ranked("diff-action-2")
    assert not [x for x in q if "is now public (was unknown)" in x]
    grouped = [x for x in q if "Exposure is now known: 12 routes are public" in x]
    assert len(grouped) == 1


def test_3_internal_to_public_still_asked_per_route():
    base = {"entry_points": [{"id": "ep:a", "method": "GET", "path": "/a", "exposure": "internal", "controls": [], "reaches": []}]}
    head = {"entry_points": [dict(base["entry_points"][0], exposure="public")]}
    q = D.questions(base, head)
    assert q == ["1. [attack surface] `GET /a` is now public (was internal). Are its controls enough for callers from outside?"]


def test_4_tls_flow_to_new_external_system_is_not_top_rank():
    """api.mailgun.net reached over https (fixture) says tls; tls to a new system ranks with the rank-1
    questions (after a login-without-authz entry point), plaintext ranks 0 (before it)."""
    ext = [x for x in ranked("diff-action-4") if "New external system **api.mailgun.net**" in x]
    assert ext and "Encryption in transit: tls" in ext[0]

    def q(enc):
        head = {"controls": [{"id": "ctl:a", "kind": "authn", "name": "login_required"}],
                "entry_points": [{"id": "ep:a", "method": "POST", "path": "/a", "exposure": "public", "controls": ["ctl:a"], "reaches": []}],
                "processes": [{"id": "proc:p", "name": "handler"}],
                "entities": [{"id": "ext:m", "name": "mail.example.com", "identity": ["entity", "mail.example.com", "outbound"]}],
                "flows": [{"id": "fl:1", "source": "proc:p", "target": "ext:m", "encryption": enc, "payload": {"data_classes": ["pii"]}}]}
        return D.questions({}, head)
    assert "requires a login" in q("tls")[0] and "mail.example.com" in q("tls")[1]
    assert "mail.example.com" in q("none")[0]


def test_5_new_store_with_sensitive_data_is_asked_once():
    q = ranked("diff-action-5")
    about = [x for x in q if "**Postgres: address**" in x]
    assert len(about) == 1 and "New data store" in about[0]


def test_5_existing_store_now_holding_pii_is_still_asked():
    st = {"id": "store:a", "name": "Postgres: a", "data_classes": [], "encryption_at_rest": "unknown"}
    q = D.questions({"stores": [st]}, {"stores": [dict(st, data_classes=["pii"])]})
    assert q == ["1. [assets] **Postgres: a** now holds pii: is it encrypted at rest (currently unknown), and who can reach it directly?"]


def test_6_asset_overflow_marker_is_not_a_question():
    stores = [{"id": f"store:{i:02d}", "name": f"Postgres: t{i}", "data_classes": [], "encryption_at_rest": "unknown"} for i in range(11)]
    head = [dict(s, data_classes=["pii"]) for s in stores]
    q = D.questions({"stores": stores}, {"stores": head})
    assert not [x for x in q if "... " in x]
    assert len(q) == 11 and all("now holds pii" in x for x in q)


def test_7_own_database_crossings_are_grouped_below_authz():
    """Eleven login-protected CRUD routes, each reading its own new pii table in the app's existing Postgres."""
    q = ranked("diff-action-7")
    crossings = [x for x in q if "across a trust boundary" in x]
    assert len(crossings) == 1 and "11 new flows" in crossings[0]
    authz = [n for n, x in enumerate(q) if "requires a login but no authorization check" in x]
    assert len(authz) == 11 and max(authz) < q.index(crossings[0])
    base, head = models("diff-action-7")
    listed = D.questions(base, head)[:D.MAX_QUESTIONS]
    assert sum("requires a login but no authorization check" in x for x in listed) == 11


def test_7_crossing_to_an_external_entity_keeps_top_rank():
    head = {"entities": [{"id": "ext:a", "name": "api.example.com", "identity": ["entity", "api.example.com", "outbound"]}],
            "processes": [{"id": "proc:p", "name": "handler"}], "boundaries": [{"id": "b:1", "name": "internet"}],
            "flows": [{"id": "fl:1", "source": "proc:p", "target": "ext:a", "crosses_boundary": ["b:1"], "encryption": "none",
                       "payload": {"data_classes": ["pii"]}}]}
    base = dict(head, flows=[])
    q = D.questions(base, head)
    assert len(q) == 1 and "flows from handler to api.example.com" in q[0]
    # an own-store flow ranks below it
    head2 = dict(head, stores=[{"id": "store:s", "name": "Postgres: t", "data_classes": []}])
    head2["flows"] = head["flows"] + [{"id": "fl:0", "source": "proc:p", "target": "store:s", "crosses_boundary": ["b:1"], "encryption": "none",
                                      "payload": {"data_classes": ["pii"]}}]
    base2 = dict(head2, flows=[])
    q2 = D.questions(base2, head2)
    assert "api.example.com" in q2[0] and "Postgres: t" in q2[1]


def test_8_fastapi_pydantic_body_counts_as_input_validation():
    base, head = models("diff-action-8")
    ctl = {c["id"]: c for c in head["controls"]}
    ep = next(e for e in head["entry_points"] if (e["method"], e["path"]) == ("POST", "/items"))
    assert "input_validation" in {ctl[c]["kind"] for c in ep["controls"]}
    assert not [x for x in D.questions(base, head) if "No input validation" in x]


def test_8_flask_route_without_schema_still_has_no_validation():
    base, head = models("diff-action-1")
    ctl = {c["id"]: c for c in head["controls"]}
    ep = next(e for e in head["entry_points"] if (e["method"], e["path"]) == ("POST", "/users"))
    assert "input_validation" not in {ctl[c]["kind"] for c in ep["controls"]}
    assert [x for x in D.questions(base, head) if "No input validation" in x]


def test_9_action_docs_match_the_fetch_behaviour():
    doc = open(os.path.join(ROOT, "docs", "action.md"), encoding="utf-8").read()
    action = open(os.path.join(ROOT, "action.yml"), encoding="utf-8").read()
    assert re.search(r"git fetch[^\n]*origin \"\$want\"", action)          # the action fetches the base itself
    assert "fetch-depth: 0` is recommended" in doc and "is required" not in doc
    assert "each tied to one changed" not in doc


def _validation_on(name, method, path):
    base, head = models(name)
    ctl = {c["id"]: c for c in head["controls"]}
    ep = next(e for e in head["entry_points"] if (e["method"], e["path"]) == (method, path))
    return [ctl[c]["name"] for c in ep["controls"] if ctl[c]["kind"] == "input_validation"], D.questions(base, head)


@pytest.mark.parametrize("name", ["diff-action-8-v8_settings_only", "diff-action-8-v8_depends"])
def test_8_dependency_injected_schema_is_not_request_validation(name):
    """`settings: AppSettings = Depends(...)` (BaseSettings) and `user: CurrentUser = Depends(get_user)` (BaseModel)
    are dependency results, not the request body; the handler reads the raw body, so validation is still asked about."""
    names, q = _validation_on(name, "POST", "/notes")
    assert names == []
    assert [x for x in q if "No input validation was found on `POST /notes`" in x]


def test_8_annotated_body_schema_still_counts():
    names, _q = _validation_on("diff-action-8-v8_annot", "PUT", "/orders/{oid}")
    assert names == ["OrderIn (request schema)"]


def test_8_settings_and_typeddict_are_never_request_schemas(tmp_path):
    """Even without Depends, a BaseSettings or TypedDict parameter (or a subclass) is not a validated request body."""
    (tmp_path / "main.py").write_text(
        "from typing import TypedDict\nfrom fastapi import FastAPI\nfrom pydantic_settings import BaseSettings\n\n"
        "app = FastAPI()\n\nclass Cfg(BaseSettings):\n    a: int = 1\n\nclass MoreCfg(Cfg):\n    b: int = 2\n\n"
        "class Shape(TypedDict):\n    x: int\n\n"
        "@app.post('/a')\ndef a(cfg: MoreCfg, s: Shape):\n    return {}\n")
    head = analyze(str(tmp_path), name="x")[3]
    assert not [c for c in head["controls"] if c["kind"] == "input_validation"]


def test_9_example_workflow_matches_the_fetch_behaviour():
    wf = open(os.path.join(ROOT, "examples", "workflows", "design-delta.yml"), encoding="utf-8").read()
    assert "must be available" not in wf
    assert re.search(r"fetch-depth: 0\s+# recommended", wf)
