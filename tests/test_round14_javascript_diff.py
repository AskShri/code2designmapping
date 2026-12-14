"""Round 14: javascript-diff findings of the v0.12 review (javascript-diff-1 .. javascript-diff-13), replayed on
minimal copies of the reviewer's fixtures (tests/fixtures14/javascript-diff/<finding-id>)."""
import os
import shutil
import subprocess
import sys
import time

import pytest
import yaml

from code2design import diff as D
from code2design.pipeline import analyze

FX = os.path.join(os.path.dirname(__file__), "fixtures14", "javascript-diff")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def run(*parts):
    idx, facts, cg, ir = analyze(os.path.join(FX, *parts))
    names = {x["id"]: x["name"] for k in ("processes", "entities", "stores") for x in ir[k]}
    ctl = {c["id"]: c for c in ir["controls"]}
    r = {f"{e['method']} {e['path']}": ([(ctl[c]["kind"], bool(ctl[c].get("conditional"))) for c in e["controls"]],
                                        sorted(names[x] for x in e["reaches"])) for e in ir["entry_points"]}
    return r, facts, ir


def questions(*parts, cap=None):
    base = analyze(os.path.join(FX, *parts, "base"), name="x")[3]
    head = analyze(os.path.join(FX, *parts, "head"), name="x")[3]
    old = D.MAX_QUESTIONS
    if cap:
        D.MAX_QUESTIONS = cap
    try:
        return D.questions(base, head)
    finally:
        D.MAX_QUESTIONS = old


# ---- javascript-diff-1: a typed `app` parameter keeps per-function callers
def test_1_root_app_registration_does_not_take_the_sub_apps_auth():
    r, facts, _ir = run("javascript-diff-1", "root-two")
    assert r["GET /status"][0] == []
    assert r["GET /admin/dashboard"][0] == [("authn", False)]
    assert "GET /dashboard" not in r


def test_1_function_called_with_the_root_app_and_a_sub_app_is_not_reported_authenticated():
    r, facts, _ir = run("javascript-diff-1", "root-both")
    assert r["GET /ping"][0] == [] and r["POST /echo"][0] == []
    assert r["GET /admin/dashboard"][0] == [("authn", False)]
    assert r["GET /"][0] == []


# ---- javascript-diff-2: mw.unless({ path }) tests the request URL, not the route template
def test_2_unless_regex_on_a_parameter_route_is_conditional_and_a_param_string_never_matches():
    r, _facts, _ir = run("javascript-diff-2", "unless-regex")
    assert r["GET /invoices/{id}"][0] == [("authn", True)]
    assert r["GET /files/{name}"][0] == [("authn", True)]
    assert r["GET /reports/{year}"][0] == [("authn", False)]
    assert r["GET /accounts"][0] == [("authn", False)]


def test_2_use_original_url_false_matches_below_the_mount_point():
    r, _facts, _ir = run("javascript-diff-2", "unless-origurl")
    assert r["POST /api/login"][0] == []
    assert r["GET /api/me"][0] == [("authn", False)]


def test_2_unless_rule_decisions():
    from code2design.routing import Routing
    assert Routing._unless([{"exact": "/login"}], "/login") is True
    assert Routing._unless([{"exact": "/reports/:year"}], "/reports/{year}") is False
    assert Routing._unless([{"exact": "/users/42"}], "/users/{id}") == "maybe"
    assert Routing._unless([{"regex": "^\\/public"}], "/public/{id}") is True
    assert Routing._unless([{"regex": "^\\/x\\/\\d+$"}], "/x/{id}") == "maybe"
    assert Routing._unless([{"regex": "(?<n>bad"}], "/a") == "maybe"     # cannot be evaluated: kept, conditional


# ---- javascript-diff-3: twilio.webhook({ validate }) resolved through bindings
def test_3_twilio_validate_resolved_or_conditional():
    r, _facts, _ir = run("javascript-diff-3")
    assert r["POST /c-cfg"][0] == []                    # config.twilio.validate is false
    assert r["POST /e-spread"][0] == []                 # { ...config.twilio } carries validate: false
    for p in ("POST /a-env", "POST /b-var", "POST /i-shorthand"):
        assert r[p][0] == [("authn", True)], p
    assert r["POST /g-ok"][0] == [("authn", False)]
    assert r["POST /h-token-false"][0] == [] and r["POST /f-cfgobj"][0] == []


# ---- javascript-diff-4: developer defaults do not make an env var 'loopback only'
@pytest.mark.parametrize("name", ["env-example", "env-configmap", "mono"])
def test_4_dev_defaults_and_other_services_do_not_replace_the_env_var(name):
    r, facts, _ir = run("javascript-diff-4", name)
    hosts = {f.get("host") for f in facts.by_kind("outbound_call") if f["file"].startswith("orders/")}
    assert "localhost" not in hosts
    assert r["POST /orders"][1], r["POST /orders"]


def test_4_deployed_loopback_value_still_keeps_the_loopback_default(tmp_path):
    shutil.copytree(os.path.join(FX, "javascript-diff-4", "env-example"), tmp_path / "a")
    (tmp_path / "a" / "docker-compose.yml").write_text(
        "services:\n  orders:\n    build: ./orders\n    network_mode: host\n    environment:\n      - PAYMENTS_URL=http://localhost:4001\n")
    facts = analyze(str(tmp_path / "a"))[1]
    hosts = {f.get("host") for f in facts.by_kind("outbound_call") if f["file"].startswith("orders/")}
    assert "env:PAYMENTS_URL" not in hosts


# ---- javascript-diff-5: koa-swagger-decorator router.map / mapDir
def test_5_router_map_registers_the_decorated_routes():
    r, _facts, _ir = run("javascript-diff-5")
    assert r["GET /users"][0] == [("authn", False)]
    assert r["DELETE /users/{id}"][0] == [("authn", False)]
    assert "GET /swagger-json" in r


def test_5_map_dir_and_unresolved_map(tmp_path):
    root = tmp_path / "m"
    shutil.copytree(os.path.join(FX, "javascript-diff-5"), root)
    p = root / "src" / "routes.ts"
    p.write_text(p.read_text().replace("router.map(UserController, { doValidation: false });",
                                       "router.mapDir(path.resolve(__dirname, 'controller'));").replace(
        'import UserController from "./controller/user";', 'import path from "path";'))
    idx, facts, cg, ir = analyze(str(root))
    eps = {(e["method"], e["path"]) for e in ir["entry_points"]}
    assert ("GET", "/users") in eps and ("DELETE", "/users/{id}") in eps
    p.write_text(p.read_text().replace("router.mapDir(path.resolve(__dirname, 'controller'));", "router.map(loadControllers());"))
    idx, facts, cg, ir = analyze(str(root))
    assert any("maps from decorated classes" in g["detail"] for g in facts.by_kind("unresolved"))


def test_5_explicit_registration_next_to_map_is_not_repeated(tmp_path):
    root = tmp_path / "m"
    shutil.copytree(os.path.join(FX, "javascript-diff-5"), root)
    p = root / "src" / "routes.ts"
    p.write_text(p.read_text().replace("router.map(UserController", 'router.get("/users", UserController.getUsers);\nrouter.map(UserController'))
    ir = analyze(str(root))[3]
    assert sum(1 for e in ir["entry_points"] if (e["method"], e["path"]) == ("GET", "/users")) == 1


def test_5_mapped_route_served_first_by_an_open_router_is_not_reported_authenticated(tmp_path):
    root = tmp_path / "m"
    shutil.copytree(os.path.join(FX, "javascript-diff-5"), root)
    (root / "src" / "open.ts").write_text('import Router from "@koa/router";\nexport const open = new Router();\n'
                                          'open.get("/users", async (ctx) => { ctx.body = []; });\n')
    p = root / "src" / "server.ts"
    p.write_text(p.read_text().replace('import { router } from "./routes";', 'import { router } from "./routes";\nimport { open } from "./open";')
                 .replace("app.use(jwt(", "app.use(open.routes());\napp.use(jwt("))
    ir = analyze(str(root))[3]
    ctl = {c["id"]: c for c in ir["controls"]}
    users = [e for e in ir["entry_points"] if (e["method"], e["path"]) == ("GET", "/users")]
    assert len(users) == 1 and not [c for c in users[0]["controls"] if ctl[c]["kind"] == "authn"]
    assert any((e["method"], e["path"]) == ("DELETE", "/users/{id}") for e in ir["entry_points"])


# ---- javascript-diff-6: router factories called with arguments, held in a variable, or on an exported object
def test_6_router_factory_with_arguments():
    r, _f, _ir = run("javascript-diff-6", "fac-args")
    assert set(r) == {"GET /api/products", "DELETE /api/admin/products/{id}", "GET /api/admin/users"}
    assert r["GET /api/products"][0] == []
    assert r["DELETE /api/admin/products/{id}"][0] == [("authn", False)] and r["GET /api/admin/users"][0] == [("authn", False)]


def test_6_router_factory_result_held_in_a_variable():
    r, _f, _ir = run("javascript-diff-6", "fac-twice")
    assert set(r) == {"GET /api/items", "GET /admin/stats"}
    assert r["GET /admin/stats"][0] == [("authn", False)] and r["GET /api/items"][0] == []


def test_6_router_factory_on_an_exported_object():
    r, _f, _ir = run("javascript-diff-6", "fac-arrow")
    assert set(r) == {"GET /api/products", "DELETE /api/admin/products/{id}"}
    assert r["DELETE /api/admin/products/{id}"][0] == [("authn", False)]


# ---- javascript-diff-7: an express() sub-app is served under its mount path
def test_7_sub_app_keeps_its_mount_prefix():
    r, _f, _ir = run("javascript-diff-7")
    assert r["GET /admin/dashboard"][0] == [("authn", False)]
    assert "GET /dashboard" not in r and r["GET /"][0] == []


# ---- javascript-diff-8: an unauthenticated infrastructure route of unknown exposure is asked about
def test_8_new_swagger_pages_without_descriptor_raise_one_question():
    q = questions("javascript-diff-8")
    hit = [x for x in q if "koa-swagger-decorator" in x]
    assert len(hit) == 1
    assert "`GET /swagger-html`" in hit[0] and "`GET /swagger-json`" in hit[0] and "exposure is unknown" in hit[0]


# ---- javascript-diff-9: per-route questions are grouped; every top-rank category gets a slot
def test_9_flood_of_routes_is_one_question_and_the_external_system_is_listed():
    q = questions("javascript-diff-9", "diff-flood")
    assert len([x for x in q if "can be called without authentication" in x]) == 1
    grouped = next(x for x in q if "can be called without authentication" in x)
    assert grouped.split("] ", 1)[1].startswith("14 new entry points") and "`POST /signup`" in grouped
    assert any("New external system **crm.partner-example.com**" in x for x in q)
    assert any("New weakness: plain http:// to crm.partner-example.com" in x for x in q)
    assert not any("more questions" in x for x in q)


def test_9_routes_that_became_public_are_one_question():
    q = questions("javascript-diff-9", "diff-publish")
    pub = [x for x in q if "now public (were internal)" in x or "is now public (was internal)" in x]
    assert len(pub) == 1 and "15 routes are now public" in pub[0]
    assert any("New weakness: plain http://" in x for x in q)


def test_9_truncation_keeps_one_question_of_each_top_rank_category():
    ep = lambda i: {"id": f"ep:{i:02d}", "method": "GET", "path": f"/r{i:02d}", "exposure": "public",  # noqa: E731
                    "controls": ["c:auth"], "reaches": []}
    base = {"controls": [{"id": "c:auth", "kind": "authn", "name": "jwt"}], "entry_points": [ep(i) for i in range(14)]}
    head = {"controls": [], "entry_points": [dict(ep(i), controls=[]) for i in range(14)],
            "processes": [{"id": "proc:p", "name": "h"}],
            "entities": [{"id": "ext:m", "name": "crm.example.com", "identity": ["entity", "crm.example.com", "outbound"]}],
            "flows": [{"id": "fl:1", "source": "proc:p", "target": "ext:m", "encryption": "none", "payload": {"data_classes": ["pii"]}}]}
    q = D.questions(base, head)
    assert any("crm.example.com" in x for x in q[:D.MAX_QUESTIONS])
    assert q[-1].strip().endswith("are not listed.")
    lost = [x for x in q if "no longer has" in x]
    assert [x.split("`")[1] for x in lost] == sorted(x.split("`")[1] for x in lost)     # ordered by path, not by id


# ---- javascript-diff-10: SwaggerRouter through plain require forms
@pytest.mark.parametrize("name", ["koa-req", "koa-req2"])
def test_10_swagger_router_from_require(name):
    r, _f, _ir = run("javascript-diff-10", name)
    assert r["GET /"][0] == []
    assert r["GET /users"][0] == [("authn", False)]
    assert "GET /swagger-json" in r and "GET /swagger-html" in r


def test_10_unknown_class_of_a_router_package_is_a_gap(tmp_path):
    root = tmp_path / "k"
    shutil.copytree(os.path.join(FX, "javascript-diff-10", "koa-req"), root)
    p = root / "src" / "server.js"
    p.write_text(p.read_text().replace("require('koa-swagger-decorator').SwaggerRouter", "require('koa-swagger-decorator').OtherRouter"))
    facts = analyze(str(root))[1]
    assert any("not recognised as a router" in g["detail"] for g in facts.by_kind("unresolved"))


# ---- javascript-diff-11: callers that import the helper through a barrel
def test_11_barrel_caller_is_considered():
    r, facts, ir = run("javascript-diff-11")
    hosts = {f.get("host") for f in facts.by_kind("outbound_call") if f["file"] == "src/lib/http.js"}
    assert "api.github.com" not in hosts
    assert "api.github.com" not in [e["name"] for e in ir["entities"]]


# ---- javascript-diff-12: env defaults are looked up in one pass over the config files
def test_12_env_lookup_cost_is_linear(tmp_path):
    def build(root, nvars, nconf):
        os.makedirs(root / "packages")
        lines = ["const express = require('express');", "const axios = require('axios');", "const app = express();"]
        for i in range(nvars):
            lines.append(f"app.get('/r{i}', async (req, res) => res.json((await axios.get((process.env.SVC_{i}_URL || "
                         f"'http://localhost:{4000 + i}') + '/x')).data));")
        lines.append("app.listen(3000);")
        (root / "server.js").write_text("\n".join(lines) + "\n")
        (root / "package.json").write_text('{"name":"api","dependencies":{"express":"^4","axios":"^1"}}')
        for j in range(nconf):
            d = root / "packages" / f"p{j:04d}"
            d.mkdir()
            (d / ".env").write_text("".join(f"OTHER_{j}_{k}=http://localhost:{k}\n" for k in range(20)))
        return str(root)
    # 300 variables with a localhost default: ten times the config files may not cost (nearly) ten times as much
    t = time.time()
    analyze(build(tmp_path / "small", 300, 100))
    small = time.time() - t
    t = time.time()
    analyze(build(tmp_path / "big", 300, 1000))
    big = time.time() - t
    assert big < 3 * small + 1.0, (small, big)


# ---- javascript-diff-13: a shallow checkout with no named base fetches the parent commit
def _git(cwd, *args):
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True,
                   env=dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@e", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@e"))


def _step(tmp_path, clone):
    action = yaml.safe_load(open(os.path.join(ROOT, "action.yml"), encoding="utf-8"))
    step = next(s for s in action["runs"]["steps"] if s.get("id") == "diff")
    script = tmp_path / "step.sh"
    script.write_text(step["run"])
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    shim = bindir / "code2design"
    shim.write_text(f"#!/bin/bash\nPYTHONPATH={ROOT} exec {sys.executable} -m code2design \"$@\"\n")
    shim.chmod(0o755)
    rt = tmp_path / "rt"
    rt.mkdir(exist_ok=True)
    env = dict(os.environ, PATH=f"{bindir}:{os.environ['PATH']}", RUNNER_TEMP=str(rt), GITHUB_REPOSITORY="o/r", GITHUB_SHA="0" * 40,
               GITHUB_STEP_SUMMARY=str(rt / "summary.md"), GITHUB_OUTPUT=str(rt / "output"), C2D_PATH=".", C2D_NAME="", C2D_BASE="",
               C2D_PR_BASE="", C2D_BEFORE="", C2D_REPO_URL="https://github.com/o/r", C2D_PR="")
    p = subprocess.run(["bash", str(script)], cwd=clone, env=env, capture_output=True, text=True)
    return p, (rt / "output").read_text() if (rt / "output").exists() else "", (rt / "code2design" / "delta.md")


@pytest.mark.skipif(shutil.which("git") is None, reason="git not available")
def test_13_shallow_checkout_without_base_compares_with_the_parent(tmp_path):
    origin = tmp_path / "origin"
    origin.mkdir()
    _git(origin, "init", "-q")
    (origin / "package.json").write_text('{"name":"a","dependencies":{"express":"^4"}}')
    (origin / "server.js").write_text("const express = require('express');\nconst app = express();\n"
                                      "app.get('/a', (req, res) => res.json({}));\napp.listen(3000);\n")
    _git(origin, "add", "-A"); _git(origin, "commit", "-qm", "one")
    (origin / "server.js").write_text((origin / "server.js").read_text().replace("app.listen", "app.get('/extra', (req, res) => res.json({}));\napp.listen"))
    _git(origin, "commit", "-qam", "two")
    clone = tmp_path / "clone"
    _git(tmp_path, "clone", "-q", "--depth", "1", f"file://{origin}", str(clone))
    p, out, delta = _step(tmp_path, clone)
    assert p.returncode == 0, p.stderr
    text = delta.read_text()
    assert "GET /extra" in text and "GET /a" not in text.split("### Removed")[0].split("### New")[1]
    # the first commit of a repository: no base at all -> said so, not a revisit
    first = tmp_path / "first"
    _git(tmp_path, "clone", "-q", f"file://{origin}", str(first))
    _git(first, "checkout", "-q", "HEAD~1")
    _git(first, "checkout", "-q", "--orphan", "solo"); _git(first, "commit", "-qm", "solo")
    shutil.rmtree(tmp_path / "rt")
    p, out, delta = _step(tmp_path, first)
    assert p.returncode == 0, p.stderr
    assert "revisit=false" in out and "No base commit" in delta.read_text()


def test_13_docs_describe_the_parent_fetch():
    doc = open(os.path.join(ROOT, "docs", "action.md"), encoding="utf-8").read()
    action = open(os.path.join(ROOT, "action.yml"), encoding="utf-8").read()
    assert "--deepen=1" in action and "no base commit" in doc.lower()


# ---- verifier variants (round 14, second pass)
def test_1_untyped_register_function_called_with_the_root_app_and_a_sub_app():
    # plain JS `function register(app)`: one copy of each route per caller, each with that caller's prefix and controls
    r, _f, _ir = run("javascript-diff-1", "plain-js-two")
    assert r["GET /health"][0] == [] and r["DELETE /cache"][0] == []
    assert r["GET /admin/health"][0] == [("authn", False)] and r["DELETE /admin/cache"][0] == [("authn", False)]


def test_1_typed_register_function_given_two_sub_apps_keeps_both_controls():
    r, _f, _ir = run("javascript-diff-1", "two-sub-apps")
    assert "GET /stats" not in r
    assert r["GET /admin/stats"][0] == [("authn", False)] and r["GET /ops/stats"][0] == [("authn", False)]


def test_1_two_mounts_at_one_path_keep_only_the_shared_controls_unconditional():
    from code2design.routing import Routing

    class F:
        def __init__(self, fs):
            self.fs = fs

        def by_kind(self, k):
            return [f for f in self.fs if f["kind"] == k]

    ev = lambda line: [{"start_line": line}]
    fs = [dict(kind="router", file="s.js", local="app", root=True, evidence=ev(1)),
          dict(kind="router", file="s.js", local="a", root=True, evidence=ev(2)),
          dict(kind="router", file="s.js", local="b", root=True, evidence=ev(3)),
          dict(kind="router", file="r.js", local="r", root=False, evidence=ev(1)),
          dict(kind="router_mount", id="m1", file="s.js", parent="app", prefix="/x", child_file="s.js", child_local="a", evidence=ev(10)),
          dict(kind="router_mount", id="m2", file="s.js", parent="app", prefix="/x", child_file="s.js", child_local="b", evidence=ev(11)),
          dict(kind="router_mount", id="m3", file="s.js", parent="a", prefix="", child_file="r.js", child_local="r", evidence=ev(8)),
          dict(kind="router_mount", id="m4", file="s.js", parent="b", prefix="", child_file="r.js", child_local="r", evidence=ev(9)),
          dict(kind="control", id="c1", scope="router", file="s.js", router="a", evidence=ev(5)),
          dict(kind="control", id="c2", scope="router", file="s.js", router="app", evidence=ev(4))]
    rt = Routing(F(fs), lambda p: "svc")
    copies = rt.resolve_all(dict(file="r.js", router="r", path="/y", evidence=ev(2)))
    assert len(copies) == 1
    full, ctls, _rooted = copies[0]
    assert full == "/x/y"
    assert {c["id"]: bool(c.get("conditional")) for c in ctls} == {"c1": True, "c2": False}


def test_6_router_factory_mounted_twice_is_served_at_both_paths():
    r, _f, _ir = run("javascript-diff-6", "fac-mounted-twice")
    assert r["GET /admin/stats"][0] == [("authn", False)] and r["GET /admin2/stats"][0] == [("authn", False)]
    assert r["GET /open"][0] == [] and r["GET /closed"][0] == [("authn", False)]


def test_5_route_mapped_before_an_explicit_registration_is_not_reported_authenticated():
    _r, _f, ir = run("javascript-diff-5-map-first")
    ctl = {c["id"]: c for c in ir["controls"]}
    for m, p in (("GET", "/users"), ("DELETE", "/users/{id}")):
        copies = [e for e in ir["entry_points"] if (e["method"], e["path"]) == (m, p)]
        assert copies, (m, p)
        assert not any(ctl[c]["kind"] == "authn" and not ctl[c].get("conditional") for e in copies for c in e["controls"]), (m, p)
        assert any(not [c for c in e["controls"] if ctl[c]["kind"] == "authn"] for e in copies)


@pytest.mark.parametrize("name", ["k8s-configmap-other", "k8s-deploy-other"])
def test_4_kubernetes_values_of_another_workload_do_not_replace_the_env_var(name):
    _r, facts, _ir = run("javascript-diff-4", name)
    hosts = {f.get("host") for f in facts.by_kind("outbound_call") if f["file"].startswith("orders/")}
    assert hosts == {"env:PAYMENTS_URL"}, hosts


def test_4_kubernetes_values_of_the_own_workload_still_count(tmp_path):
    root = tmp_path / "k"
    shutil.copytree(os.path.join(FX, "javascript-diff-4", "k8s-configmap-other"), root)
    (root / "deploy" / "orders.yaml").write_text(
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: orders\nspec:\n  template:\n    spec:\n      containers:\n"
        "        - name: orders\n          image: registry.example.com/orders:1\n          envFrom:\n            - configMapRef:\n"
        "                name: reporting-config\n")
    facts = analyze(str(root))[1]
    hosts = {f.get("host") for f in facts.by_kind("outbound_call") if f["file"].startswith("orders/")}
    assert "env:PAYMENTS_URL" not in hosts and "localhost" in hosts


def test_11_star_re_export_barrel_caller_is_considered():
    _r, facts, ir = run("javascript-diff-11-star")
    hosts = {f.get("host") for f in facts.by_kind("outbound_call") if f["file"] == "src/lib/http.js"}
    assert "api.github.com" not in hosts
    assert "api.github.com" not in [e["name"] for e in ir["entities"]]
