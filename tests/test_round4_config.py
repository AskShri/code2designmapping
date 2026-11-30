"""Round 4 regressions for the configuration detector and the repository index
(compose projects, reverse-proxy exposure, shared build contexts, Azure transport flags, scope globs,
front-end assets, source encodings and JSONC tsconfig files)."""
import functools, os
import pytest
from conftest import ROOT
from code2design.pipeline import analyze
from code2design.index import RepoIndex, glob_re, strip_jsonc, _load_jsonc

FX = os.path.join(ROOT, "tests", "fixtures4", "config")


@functools.lru_cache(maxsize=None)
def run(name, include=None, exclude=None):
    return analyze(os.path.join(FX, name), include=list(include) if include else None, exclude=list(exclude) if exclude else None)


def hints(facts, name=None, source="compose"):
    return [f for f in facts.by_kind("boundary_hint") if f["source"] == source and (name is None or f["name"] == name)]


def eps(ir):
    return {(e["method"], e["path"]): e for e in ir["entry_points"]}


def boundary_of(ir, pid):
    return sorted(b["name"] for b in ir["boundaries"] if pid in b["contains"] and b["kind"] != "network_segment")


# ------------------------------------------------------------------ synthesis#2: routed through a published reverse proxy
@pytest.mark.parametrize("fixture", ["traefik_routed", "nginx_depends_on"])
def test_service_behind_published_reverse_proxy_is_public(fixture):
    _idx, facts, _cg, ir = run(fixture)
    (backend,) = hints(facts, "backend")
    assert backend["exposed"] is True and backend["ports"] == [] and backend["exposed_via"]
    ep = eps(ir)[("POST", "/api/login")]
    assert ep["exposure"] == "public"
    w = [w for w in ir["weaknesses"] if w["kind"] == "unauthenticated_entry_point"]
    assert len(w) == 1 and w[0]["cwe"] == "CWE-306" and w[0]["applies_to"] == [ep["id"]]
    agents = {a["name"] for a in ir["threat_agents"]}
    assert "Anonymous HTTP caller" in agents and "Workload inside the deployment calling HTTP client endpoints" not in agents
    assert "Internal HTTP client" not in {e["name"] for e in ir["entities"]}


def test_traefik_labels_and_proxy_kind_are_recorded():
    _idx, facts, _cg, _ir = run("traefik_routed")
    (backend,) = hints(facts, "backend")
    (proxy,) = hints(facts, "proxy")
    assert backend["routed_by"] == "traefik" and backend["exposed_via"] == ["routed by traefik proxy 'proxy' (labels)"]
    assert proxy["proxy"] == "traefik" and proxy["infra"] is True


def test_reverse_proxy_depends_on_is_a_declared_link():
    _idx, facts, _cg, _ir = run("nginx_depends_on")
    links = [(f["source_service"], f["target_host"], f["via"]) for f in facts.by_kind("declared_link")]
    assert ("web", "backend", "depends_on") in links


def test_traefik_routing_needs_a_published_proxy_and_proxy_targets_come_from_config(tmp_path):
    (tmp_path / "api").mkdir()
    (tmp_path / "api" / "app.py").write_text("from flask import Flask\napp = Flask(__name__)\n\n@app.route('/x')\ndef x():\n    return 'x'\n")
    (tmp_path / "conf").mkdir()
    (tmp_path / "conf" / "site.conf").write_text("server {\n  location / {\n    proxy_pass http://api:5000;\n  }\n}\n")
    (tmp_path / "compose.yml").write_text("services:\n  proxy:\n    image: traefik:3\n  api:\n    build: ./api\n    labels:\n      - traefik.enable=true\n"
                                          "  edge:\n    image: nginx\n    volumes:\n      - ./conf:/etc/nginx/conf.d:ro\n")
    (tmp_path / "compose.override.yml").write_text("services:\n  edge:\n    ports:\n      - 8080:80\n")
    _idx, facts, _cg, _ir = analyze(str(tmp_path))
    api = hints(facts, "api")
    assert api and all(h["exposed"] and h["exposed_via"] == ["reverse proxy 'edge' forwards to it (proxy configuration conf/site.conf)"] for h in api)
    assert ("edge", "api", "proxy configuration") in [(f["source_service"], f["target_host"], f["via"]) for f in facts.by_kind("declared_link")]
    edge = hints(facts, "edge")
    assert {h["evidence"][0]["path"] for h in edge} == {"compose.yml", "compose.override.yml"}
    assert all(h["infra"] and h["proxy"] == "nginx" and h["exposed"] for h in edge)        # the override entry inherits the image


def test_published_proxy_with_unresolved_routing_marks_services_unresolved(tmp_path):
    (tmp_path / "api").mkdir()
    (tmp_path / "api" / "app.py").write_text("from flask import Flask\napp = Flask(__name__)\n")
    (tmp_path / "compose.yml").write_text("services:\n  edge:\n    image: nginx\n    ports: ['80:80']\n  api:\n    build: ./api\n")
    _idx, facts, _cg, _ir = analyze(str(tmp_path))
    (api,) = hints(facts, "api")
    assert api["exposed"] is False and api["exposure_unresolved"] is True


# ------------------------------------------------------------------ synthesis#3: services sharing build context '.'
def test_shared_build_context_uses_dockerfile_directory_and_override_ports():
    _idx, facts, _cg, ir = run("shared_build_context")
    web, api = hints(facts, "webmvc"), hints(facts, "publicapi")
    assert {h["context"] for h in web} == {"web"} and {h["context"] for h in api} == {"api"}
    assert all(h["build_context"] == "." and h["dockerfile"] == "web/Dockerfile" and not h["infra"] for h in web)
    assert all(h["exposed"] for h in web) and not any(h["exposed"] for h in api)        # 8000:8000 only in the override
    names = {b["name"] for b in ir["boundaries"]}
    assert {"container: webmvc", "container: publicapi"} <= names
    e = eps(ir)
    assert boundary_of(ir, e[("GET", "/home")]["process"]) == ["container: webmvc"]
    assert boundary_of(ir, e[("GET", "/api/items")]["process"]) == ["container: publicapi"]
    shared = [p["id"] for p in ir["processes"] if any(ev["path"].startswith("shared/") for ev in p["evidence"])]
    assert shared and not any(b["name"].startswith("container: ") and set(shared) & set(b["contains"]) for b in ir["boundaries"])
    assert e[("GET", "/home")]["exposure"] == "public" and e[("GET", "/api/items")]["exposure"] == "internal"


def test_root_dockerfiles_in_shared_context_are_attributed_by_their_command():
    _idx, facts, _cg, ir = run("shared_root_dockerfiles")
    assert {h["context"] for h in hints(facts, "webmvc")} == {"web"} and {h["context"] for h in hints(facts, "publicapi")} == {"api"}
    assert {"container: webmvc", "container: publicapi"} <= {b["name"] for b in ir["boundaries"]}


def test_undecidable_shared_build_context_is_a_gap(tmp_path):
    for d in ("a", "b"):
        (tmp_path / d).mkdir()
        (tmp_path / d / "main.py").write_text("print(1)\n")
    (tmp_path / "Dockerfile.one").write_text("FROM python:3.12\nCOPY . .\nCMD python -m app\n")
    (tmp_path / "Dockerfile.two").write_text("FROM python:3.12\nCOPY . .\nCMD python -m app\n")
    (tmp_path / "docker-compose.yml").write_text("services:\n  one:\n    build:\n      context: .\n      dockerfile: Dockerfile.one\n"
                                                 "  two:\n    build:\n      context: .\n      dockerfile: Dockerfile.two\n")
    _idx, facts, _cg, ir = analyze(str(tmp_path))
    details = [u["detail"] for u in facts.by_kind("unresolved")]
    assert any("one, two" in d and "same directory '.'" in d for d in details)
    assert any("one, two" in g["detail"] for g in ir["gaps"])


# ------------------------------------------------------------------ standards#7: Azure HTTPS-only is transport, not at-rest
@pytest.mark.parametrize("fixture", ["azure_https_off", "azure_https_off_v4"])
def test_azure_https_only_disabled_is_cleartext_transport(fixture):
    _idx, facts, _cg, ir = run(fixture)
    (st,) = [f for f in facts.by_kind("store_access") if f.get("iac") == "terraform"]
    assert st["encryption_at_rest"] == "yes"                       # Storage Service Encryption is always on
    kinds = [(w["weakness_kind"], w["name"]) for w in facts.by_kind("weakness")]
    assert kinds == [("unencrypted_transport", "azurerm_storage_account.uploads allows plain HTTP (HTTPS-only disabled)")]
    assert not any(w["cwe"] == "CWE-311" for w in ir["weaknesses"])
    assert [w["cwe"] for w in ir["weaknesses"]] == ["CWE-319"]
    assert all(s["encryption_at_rest"] != "no" for s in ir["stores"])


def test_azure_https_only_enabled_has_no_weakness():
    _idx, facts, _cg, ir = run("azure_https_on")
    assert ir["weaknesses"] == [] and [s["encryption_at_rest"] for s in ir["stores"]] == ["yes"]


# ------------------------------------------------------------------ robustness#9: --include / --exclude globs
def test_glob_semantics():
    assert glob_re("**/*.js").match("server.js") and glob_re("**/*.js").match("a/b/c.js")
    assert not glob_re("*.js").match("routes/users.js")
    assert glob_re("src").match("src/a/b.ts") and not glob_re("src").match("srcx/a.ts")
    assert not glob_re("src/*.ts").match("src/a/b.ts") and glob_re("src/*.ts").match("src/a.ts")
    assert glob_re("**/test/**").match("test/x.js") and glob_re("**/test/**").match("a/test/x.js")
    assert glob_re("./src/").match("src/x.py") and glob_re("[!a]*.js").match("b.js") and not glob_re("[!a]*.js").match("a.js")


def test_include_glob_keeps_root_files_and_route_prefixes():
    idx, _facts, _cg, ir = run("scope_globs", include=("**/*.js",))
    assert "server.js" in idx.files
    assert sorted(eps(ir)) == [("GET", "/users"), ("POST", "/users")]
    assert not any("not mounted" in g["detail"] for g in ir["gaps"])
    assert not any(g["kind"] == "no_boundary_info" for g in ir["gaps"])         # the Dockerfile stays in scope
    assert ir["provenance"]["generated_from"] == "globs"                        # package.json stays in scope


def test_bare_directory_include_and_double_star_exclude():
    idx, _f, _c, _ir = run("scope_globs", include=("routes",))
    assert list(idx.files) == ["routes/users.js"] and idx.scope_misses == []
    idx, _f, _c, ir = run("scope_globs", exclude=("**/test/**",))
    assert "test/fake_server.js" not in idx.files
    assert "test" not in {p["name"] for p in ir["processes"]}


def test_include_pattern_matching_nothing_is_recorded():
    idx = RepoIndex(os.path.join(FX, "scope_globs"), include=["src"])
    assert idx.files == {} and idx.scope_misses == [("include", "src")]
    assert "Dockerfile" in idx.config_files and "package.json" in idx.config_files


# ------------------------------------------------------------------ robustness#10: front-end assets
def test_browser_scripts_and_vendored_bundles_are_front_end_assets():
    idx, _facts, _cg, ir = run("frontend_assets")
    assert "public/js/main.js" not in idx.files and "static/js/tinylib.js" not in idx.files
    assert idx.files["test/server.test.js"].is_test
    gap = [g for g in ir["gaps"] if g["kind"] == "unsupported_file" and g["detail"].startswith("front-end asset, not analyzed")]
    assert len(gap) == 1 and "public/js/main.js" in gap[0]["detail"] and "static/js/tinylib.js" in gap[0]["detail"]
    assert "Unresolved HTTP target" not in {e["name"] for e in ir["entities"]}
    assert not {"public", "static", "js", "tinylib"} & {p["name"] for p in ir["processes"]}
    for p in ir["processes"] + ir["flows"]:
        assert not any(ev["path"].startswith(("public/", "static/")) for ev in p["evidence"])


def test_server_code_under_public_dir_is_not_an_asset(tmp_path):
    (tmp_path / "public").mkdir()
    (tmp_path / "public" / "server.js").write_text("const express = require('express');\nconst app = express();\napp.get('/x', (q, r) => r.send(document));\napp.listen(1);\n")
    assert "public/server.js" in RepoIndex(str(tmp_path)).files


# ------------------------------------------------------------------ robustness#13: encodings and syntax errors
def test_encodings_and_syntax_errors():
    idx, _facts, _cg, ir = run("encodings")
    e = eps(ir)
    assert ("GET", "/café") in e and not any("�" in p for _m, p in e)
    assert ("GET", "/utf16") in e and e[("GET", "/utf16")]["evidence"][0]["path"] == "src/u16.js"
    assert idx.files["py/app.py"].encoding == "iso-8859-1" and idx.files["src/u16.js"].encoding == "utf-16"
    broken = [g for g in ir["gaps"] if g.get("path") == "src/broken.js" and g["kind"] == "unsupported_file"]
    assert len(broken) == 1 and "syntax errors at lines" in broken[0]["detail"]
    a, b = idx.files["src/broken.js"].parse_errors[0]
    assert a <= 3 <= b


def test_undecodable_bytes_are_a_gap(tmp_path):
    (tmp_path / "bad.js").write_bytes(b"const s = '\xff\xfe\xfa';\n")
    idx = RepoIndex(str(tmp_path))
    assert ("bad.js", "undecodable bytes (utf-8); string literals may be garbled") in idx.unsupported


# ------------------------------------------------------------------ coverage-real#6: JSONC tsconfig
def test_jsonc_scanner_keeps_strings():
    assert _load_jsonc(os.path.join(FX, "tsconfig_alias_glob", "tsconfig.json"))["compilerOptions"]["paths"] == {"@/*": ["./*"]}
    import json
    doc = json.loads(strip_jsonc('{"a": "a//b", "b": "x/*y", /* c */ "c": [1, 2,], // d\n "d": "e\\"//",}'))
    assert doc == {"a": "a//b", "b": "x/*y", "c": [1, 2], "d": 'e"//'}


def test_tsconfig_alias_with_glob_include_resolves():
    idx, _facts, _cg, ir = run("tsconfig_alias_glob")
    assert idx.resolve(idx.files["app.ts"], "@/lib/db") == "lib/db.ts"
    names = {s["id"]: s["name"] for s in ir["stores"]}
    assert "Postgres: Post" in [names.get(x) for x in eps(ir)[("GET", "/posts")]["reaches"]]


def test_unparseable_tsconfig_is_reported(tmp_path):
    (tmp_path / "tsconfig.json").write_text('{"compilerOptions": {"baseUrl": "."')
    (tmp_path / "a.ts").write_text('import x from "lib/x";\n')
    idx, _facts, _cg, ir = analyze(str(tmp_path))
    assert ("tsconfig.json", "could not be parsed; its path aliases are not resolved") in idx.unsupported
    assert any(g["kind"] == "unsupported_file" and g["path"] == "tsconfig.json" for g in ir["gaps"])
