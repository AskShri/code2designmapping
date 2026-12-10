"""Round-4 regressions for the output side: diff, overrides, lint, render, OTM, SARIF and the CLI."""
import copy, io, json, os, re, shutil, subprocess
from collections import OrderedDict
from contextlib import redirect_stderr, redirect_stdout
from conftest import ROOT
from code2design.pipeline import analyze

FX = os.path.join(ROOT, "tests", "fixtures4", "output")


def fx(*p):
    return os.path.join(FX, *p)


def ir_of(path, name=None):
    return analyze(path, name=name)[3]


def run_cli(*argv):
    from code2design.__main__ import main
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            code = main(list(argv))
        except SystemExit as e:              # argparse
            code = e.code
    return code, out.getvalue(), err.getvalue()


# ---------------------------------------------------------------- consistency#11: diff back-references
def test_diff_does_not_report_back_references_to_added_or_removed_elements():
    from code2design.diff import markdown
    base = ir_of(fx("rename_route", "base"), "rename-fixture")
    head = ir_of(fx("rename_route", "head"), "rename-fixture")
    text = markdown(base, head)
    assert "### New (5)" in text and "### Removed (5)" in text   # entry point, handler, two flows, its request schema
    new, removed = text.split("### New")[1].split("### Removed")[0], text.split("### Removed")[1].split("### Changed")[0]
    assert "Entry point: POST /send-verification-email" in new and "Process: POST /send-verification-email handler" in new
    assert "Entry point: POST /verification-email" in removed and "Process: POST /verification-email handler" in removed
    assert "### Changed (0)" in text
    for s in ("applies_to", "contains +", "processed_by", "held_by", "entry +"):
        assert s not in text


def test_diff_keeps_real_back_reference_changes():
    from code2design.diff import markdown
    base = ir_of(fx("rename_route", "base"), "rename-fixture")
    head = ir_of(fx("rename_route", "head_real"), "rename-fixture")
    changed = markdown(base, head).split("### Changed")[1]
    assert any("Entry point: GET /health" in l and "controls +auth" in l for l in changed.splitlines())
    ctl = [l for l in changed.splitlines() if "Control: auth" in l]
    assert ctl and all("applies_to +GET /health" in l and "verification-email" not in l for l in ctl)


# ---------------------------------------------------------------- OTM
OTM_SCHEMA = "/home/user/iriusrisk/openthreatmodel/otm_schema.json"


def _otm_valid(otm):
    if os.path.exists(OTM_SCHEMA):
        import jsonschema
        jsonschema.validate(json.loads(json.dumps(otm)), json.load(open(OTM_SCHEMA)))


def _with_overrides(path, ir):
    from code2design import overrides as ov
    loaded, gaps = ov.load(os.path.join(path, ".code2design", "overrides.yaml"))
    if loaded:
        ir = ov.apply(ir, loaded, ".code2design/overrides.yaml")
    ir["gaps"] += gaps
    return ir


def test_otm_internal_callers_and_unplaced_elements_are_not_on_the_internet():     # standards#0
    from code2design.export_otm import to_otm
    ir = ir_of(fx("internal_caller"))
    ent = [e for e in ir["entities"] if e["name"] == "Internal HTTP client"]
    assert len(ent) == 1 and ent[0]["identity"][1] == "internal-http-client"
    assert any(e["exposure"] == "internal" for e in ir["entry_points"])
    otm = to_otm(ir)
    comp = {c["name"]: c for c in otm["components"]}
    assert comp["Internal HTTP client"]["parent"]["trustZone"] == "tz-unplaced"
    assert comp["Postgres: items"]["parent"]["trustZone"] != "tz-internet"
    for c in otm["components"]:
        if c["type"] == "datastore":
            assert c["parent"].get("trustZone") != "tz-internet"
    _otm_valid(otm)
    flask = to_otm(ir_of(os.path.join(ROOT, "tests", "fixtures", "flask_app")))
    comp = {c["name"]: c for c in flask["components"]}
    assert comp["HTTP client"]["parent"]["trustZone"] == "tz-internet"
    assert comp["hooks.example.com"]["parent"]["trustZone"] == "tz-internet"


def test_otm_unresolved_outbound_target_goes_to_placement_unknown():
    from code2design.export_otm import to_otm
    ir = ir_of(fx("internal_caller"))
    ir = copy.deepcopy(ir)
    ir["entities"].append({"id": "ext:aaaaaaaaaa", "identity": ["external", "Unresolved grpc target", "outbound"], "origin": "observed",
                           "name": "Unresolved grpc target", "kind": "system", "evidence": ir["entities"][0]["evidence"]})
    otm = to_otm(ir)
    comp = {c["name"]: c for c in otm["components"]}
    assert comp["Unresolved grpc target"]["parent"]["trustZone"] == "tz-unknown"
    assert any(z["id"] == "tz-unknown" for z in otm["trustZones"])
    _otm_valid(otm)


def test_otm_controls_mitigate_threats_and_link_weaknesses_sit_on_dataflows():    # standards#8
    from code2design.export_otm import to_otm
    ir = ir_of(fx("otm_mitigations"))
    otm = to_otm(ir)
    inst = [t for c in otm["components"] for t in c.get("threats") or []] + [t for d in otm["dataflows"] for t in d.get("threats") or []]
    referenced = {m["mitigation"] for t in inst for m in t["mitigations"]}
    assert otm["mitigations"] and {m["id"] for m in otm["mitigations"]} <= referenced
    login = next(c["id"] for c in ir["controls"] if c["name"] == "login_required")
    threats = {t["id"]: t for t in otm["threats"]}
    for route in ("GET /orders", "GET /report"):
        df = next(d for d in otm["dataflows"] if d["name"] == route)
        assert any("Spoofing" in threats[t["threat"]]["categories"] and {"mitigation": login, "state": "implemented"} in t["mitigations"] for t in df["threats"])
        handler = next(c for c in otm["components"] if c["name"] == f"{route} handler")
        assert any("Spoofing" in threats[t["threat"]]["categories"] and t["mitigations"] for t in handler["threats"])
    by_kind = {w["kind"]: w["id"] for w in ir["weaknesses"]}
    flows = {f["id"]: f for f in ir["flows"]}
    for kind, line in (("unencrypted_transport", 11), ("tls_verification_disabled", 17)):
        holders = [d for d in otm["dataflows"] if any(t["threat"] == by_kind[kind] for t in d.get("threats") or [])]
        assert holders and all(flows[d["id"]]["evidence"][0]["start_line"] == line and flows[d["id"]]["target"].startswith("ext:") for d in holders)
    _otm_valid(otm)


def test_otm_conventions_internet_zone_repository_likelihood_names():              # standards#13
    from code2design.export_otm import to_otm
    path = fx("otm_shop")
    ir = _with_overrides(path, ir_of(path))
    otm = to_otm(ir)
    inet = [z for z in otm["trustZones"] if z["id"] == "tz-internet" or (z.get("attributes") or {}).get("kind") == "internet"]
    assert len(inet) == 1 and inet[0]["type"] == "internet"
    comp = {c["name"]: c for c in otm["components"]}
    assert comp["hooks.example.com"]["parent"]["trustZone"] == comp["HTTP client"]["parent"]["trustZone"] == inet[0]["id"]
    assert all("repository" not in r for r in otm["representations"])
    assert to_otm(ir, "https://github.com/example-org/shop-svc")["representations"][0]["repository"]["url"] == "https://github.com/example-org/shop-svc"
    for t in otm["threats"]:
        assert t["risk"]["likelihood"] is None and t["attributes"]["likelihoodRated"] is False
    names = [c["name"] for c in otm["components"]]
    assert len(names) == len(set(names))
    _otm_valid(otm)
    std = open(os.path.join(ROOT, "docs", "standards.md")).read()
    assert "likelihoodRated" in std


# ---------------------------------------------------------------- SARIF
SARIF_SCHEMA = os.path.join(FX, "sarif-schema-2.1.0.json")
_URI_REF = re.compile(r"^(?:[A-Za-z0-9\-._~!$&'()*+,;=:@/?]|%[0-9A-Fa-f]{2})*$")


def _sarif_valid(doc):
    import jsonschema
    errs = list(jsonschema.Draft7Validator(json.load(open(SARIF_SCHEMA))).iter_errors(json.loads(json.dumps(doc))))
    assert not errs, [e.message for e in errs[:5]]
    for run in doc["runs"]:                              # format: uri-reference, checked without optional packages
        for r in run["results"]:
            for loc in r.get("locations", []):
                assert _URI_REF.match(loc["physicalLocation"]["artifactLocation"]["uri"])


def test_sarif_review_prompts_are_not_failures():                                 # standards#3
    from code2design.export_sarif import to_sarif
    ir = ir_of(fx("sarif_review"))
    assert any(w["kind"] == "unauthenticated_entry_point" for w in ir["weaknesses"])
    default = to_sarif(ir)
    assert not [r for r in default["runs"][0]["results"] if r["ruleId"] == "c2d/unauthenticated_entry_point"]
    full = to_sarif(ir, include_review=True)
    res = [r for r in full["runs"][0]["results"] if r["ruleId"] == "c2d/unauthenticated_entry_point"]
    assert res and all(r["kind"] == "review" and r["level"] == "none" for r in res)
    rule = next(r for r in full["runs"][0]["tool"]["driver"]["rules"] if r["id"] == "c2d/unauthenticated_entry_point")
    assert rule["defaultConfiguration"]["level"] == "none" and "security-severity" not in rule["properties"]
    assert rule["properties"]["precision"] == "low" and "security" not in rule["properties"]["tags"]
    _sarif_valid(full)
    _sarif_valid(default)


def test_sarif_failures_keep_security_severity():
    from code2design.export_sarif import to_sarif
    s = to_sarif(ir_of(fx("sarif_rules")))
    rules = {r["id"]: r for r in s["runs"][0]["tool"]["driver"]["rules"]}
    for r in s["runs"][0]["results"]:
        assert r.get("kind", "fail") == "fail" and r["level"] in ("error", "warning")
        assert "security-severity" in rules[r["ruleId"]]["properties"]


def _git_repo(tmp_path):
    repo = tmp_path / "repo"
    shutil.copytree(fx("sarif_uris", "files"), repo)
    env = dict(os.environ, GIT_AUTHOR_NAME="fx", GIT_AUTHOR_EMAIL="fx@example.invalid", GIT_COMMITTER_NAME="fx", GIT_COMMITTER_EMAIL="fx@example.invalid")
    for cmd in (["init", "-q"], ["add", "-A"], ["commit", "-q", "-m", "fixture"]):
        subprocess.run(["git", "-C", str(repo), *cmd], check=True, env=env, capture_output=True)
    return repo


def test_sarif_uris_are_repository_relative_and_encoded(tmp_path):              # standards#4
    from urllib.parse import unquote, urlsplit
    repo = _git_repo(tmp_path)
    out = tmp_path / "out"
    code, _o, err = run_cli("analyze", str(repo / "svc"), "--out", str(out), "--name", "fx", "--repo-url", "https://example.invalid/acme/mono")
    assert code in (0, 1), err
    ir = json.load(open(out / "model.ir.json"))
    assert ir["provenance"]["path_prefix"] == "svc/"
    s = json.load(open(out / "findings.sarif"))
    run = s["runs"][0]
    uris = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in run["results"]}
    assert uris == {"svc/my%20app/%5Bid%5D/client%20%231.py", "svc/my%20app/%5Bid%5D/100%25.py"}
    for u in uris:
        assert urlsplit(u).fragment == "" and os.path.isfile(os.path.join(repo, unquote(urlsplit(u).path)))
    assert "uri" not in run["originalUriBaseIds"]["SRCROOT"]
    assert run["versionControlProvenance"][0]["mappedTo"] == {"uriBaseId": "SRCROOT"}
    _sarif_valid(s)
    code, _o, err = run_cli("analyze", str(repo), "--out", str(tmp_path / "out_root"), "--name", "fx")
    ir = json.load(open(tmp_path / "out_root" / "model.ir.json"))
    assert ir["provenance"]["path_prefix"] == ""
    uris = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in json.load(open(tmp_path / "out_root" / "findings.sarif"))["runs"][0]["results"]}
    assert "svc/my%20app/%5Bid%5D/client%20%231.py" in uris


def test_sarif_rules_carry_github_metadata_and_line_hashes(tmp_path):            # standards#9
    from code2design.export_sarif import to_sarif, WEAKNESS_DOCS
    from code2design.model import WEAKNESSES
    assert set(WEAKNESS_DOCS) == set(WEAKNESSES)
    src = tmp_path / "fx"
    shutil.copytree(fx("sarif_rules"), src)
    s = to_sarif(ir_of(str(src)), source_root=str(src))
    run = s["runs"][0]
    assert run["tool"]["driver"]["semanticVersion"]
    for r in run["tool"]["driver"]["rules"]:
        assert r["fullDescription"]["text"] and r["help"]["text"] and r["help"]["markdown"]
        assert r["properties"]["precision"] in ("very-high", "high", "medium", "low")
        num = WEAKNESSES[r["id"][4:]][0].split("-")[1]
        assert any(x["target"]["id"] == num and x["target"]["toolComponent"]["name"] == "CWE" for x in r["relationships"])
        assert f"external/cwe/cwe-{num}" in r["properties"]["tags"]
    taxa = {t["id"] for t in run["taxonomies"][0]["taxa"]}
    assert run["taxonomies"][0]["name"] == "CWE" and {"489", "295"} <= taxa
    hashes = {}
    for res in run["results"]:
        fp = res["partialFingerprints"]
        assert re.fullmatch(r"[0-9a-f]+:\d+", fp["primaryLocationLineHash"]) and fp["c2dWeaknessId/v1"].startswith("wk:")
        hashes[res["ruleId"]] = fp["primaryLocationLineHash"]
    _sarif_valid(s)
    main = src / "app" / "main.py"
    main.write_text("\n\n\n" + main.read_text())                     # code moves down; the line hash stays
    s2 = to_sarif(ir_of(str(src)), source_root=str(src))
    assert {r["ruleId"]: r["partialFingerprints"]["primaryLocationLineHash"] for r in s2["runs"][0]["results"]} == hashes
    assert all("primaryLocationLineHash" not in r["partialFingerprints"] for r in to_sarif(ir_of(str(src)))["runs"][0]["results"])


def test_line_hash_matches_codeql_action_reference():
    from code2design.export_sarif import line_hashes
    # reference values from a JavaScript (BigInt) transcription of github/codeql-action's fingerprints.ts
    assert line_hashes("a\nb\n\nc\r\nd") == {1: "d06b8eeb3e030c81:1", 2: "8796a02a0b9cd43a:1", 3: "dd3bb2ba23ce2936:1", 4: "180aee12dab6264:1", 5: "a23a3dc5e078b07b:1"}
    assert line_hashes("x = 1\n  y = 2\n")[2] == line_hashes("x = 1\ny = 2\n")[2]       # leading whitespace ignored


# ---------------------------------------------------------------- schema and lint
def _schema():
    return json.load(open(os.path.join(ROOT, "schema", "dfd-ir.schema.json")))


def _both_reject(ir):
    import jsonschema
    from code2design.lint import schema_errors
    return bool(list(jsonschema.Draft202012Validator(_schema()).iter_errors(json.loads(json.dumps(ir))))) and bool(schema_errors(ir))


def test_schema_is_closed_and_binds_ids_and_weakness_kinds():                    # standards#5
    import jsonschema
    from code2design.lint import schema_errors
    ir = json.loads(json.dumps(ir_of(fx("ov_vocab", "repo"))))
    assert not list(jsonschema.Draft202012Validator(_schema()).iter_errors(ir)) and not schema_errors(ir)
    muts = [lambda x: x["processes"][0].__setitem__("levle", 7), lambda x: x["flows"][0].__setitem__("protocl", "http"),
            lambda x: x["stores"][0].__setitem__("id", "proc:" + x["stores"][0]["id"].split(":")[1]),
            lambda x: x["weaknesses"][0].__setitem__("cwe", "CWE-79"), lambda x: x["boundaries"][0].__setitem__("kind", "vpc")]
    for m in muts:
        bad = copy.deepcopy(ir)
        m(bad)
        assert _both_reject(bad)


def test_schema_vocabularies_match_overrides_and_weakness_table():
    from code2design.overrides import VOCAB
    from code2design.model import WEAKNESSES
    d = _schema()["$defs"]
    ent = {"authentication": d["authentication"], "encryption": d["encryption"], "encryption_at_rest": d["encryption_at_rest"], "data_class": d["data_class"],
           "boundary_kind": d["boundary_kind"], "asset_kind": d["asset_kind"], "agent_access": d["agent_access"], "control_kind": d["control_kind"]}
    for k, v in ent.items():
        assert list(VOCAB[k]) == v["enum"], k
    assert list(VOCAB["exposure"]) == d["entry_point"]["allOf"][1]["properties"]["exposure"]["enum"]
    rules = {b["if"]["properties"]["kind"]["const"]: b["then"]["properties"] for b in d["weakness"]["allOf"][2]["allOf"]}
    assert {k: (v["cwe"]["const"], v["severity"]["const"]) for k, v in rules.items()} == {k: (v[0], v[1]) for k, v in WEAKNESSES.items()}


def test_lint_reports_schema_violations_and_cli_fails(tmp_path):
    from code2design.lint import lint
    ir = copy.deepcopy(ir_of(fx("ov_vocab", "repo")))
    ir["boundaries"][0]["kind"] = "vpc"
    assert any(r[0] == "error" and r[1] == "schema" and "kind" in r[2] for r in lint(ir))
    p = tmp_path / "bad.json"
    p.write_text(json.dumps(ir))
    code, out, _ = run_cli("lint", str(p))
    assert code == 1 and "schema" in out


def test_overrides_values_are_checked_against_the_vocabularies(tmp_path):      # standards#5, robustness#4
    import jsonschema
    repo = fx("ov_vocab", "repo")
    out = tmp_path / "o"
    code, _o, err = run_cli("analyze", repo, "--out", str(out), "--name", "fx")
    assert "Traceback" not in err
    ir = json.load(open(out / "model.ir.json"))
    assert not list(jsonschema.Draft202012Validator(_schema()).iter_errors(ir))
    st = next(s for s in ir["stores"] if s["name"] == "Postgres: customers")
    assert st["encryption_at_rest"] == "yes" and "pii" in st["data_classes"] and "PII" not in st["data_classes"]
    assert "| yes |" in open(out / "report.md").read()
    assert not any(b["kind"] == "vpc" for b in ir["boundaries"])
    ep = next(e for e in ir["entry_points"] if e["path"] == "/customers")
    assert ep["exposure"] != "external"
    assert not any(t["access"] == "anonymous_internet" for t in ir["threat_agents"])
    assert all(len(c) > 1 for t in ir["threat_agents"] for c in t["passes_controls"])
    details = " ".join(g["detail"] for g in ir["gaps"] if g["kind"] == "unresolved")
    for v in ("external", "vpc", "anonymous_internet"):
        assert f"'{v}'" in details
    code, _o, err = run_cli("analyze", repo, "--out", str(tmp_path / "c"), "--name", "fx", "--overrides", fx("ov_vocab", "overrides_crash.yaml"))
    assert "Traceback" not in err
    ir = json.load(open(tmp_path / "c" / "model.ir.json"))
    assert any(g["kind"] == "unresolved" and "value 'True'" in g["detail"] for g in ir["gaps"])


def test_override_value_normalisation_robustness4():
    from code2design.render import View
    path = fx("ov_values")
    ir = _with_overrides(path, ir_of(path))
    from code2design.lint import schema_errors
    assert not schema_errors(ir)
    st = next(s for s in ir["stores"] if s["name"] == "Postgres: orders")
    assert st["encryption_at_rest"] == "yes" and st["data_classes"] == ["financial", "pii"]
    assert "encryption at rest: yes" in View(ir).stride() and "True" not in View(ir).stride()
    fl = next(f for f in ir["flows"] if f["id"] == "flow:s5cidneqje")
    assert fl["encryption"] == "unknown" and fl["authentication"] == "unknown"
    gaps = " ".join(g["detail"] for g in ir["gaps"])
    assert "'TLS 1.3'" in gaps and "'mTLS'" in gaps and "'pci'" in gaps and "'P, o, s" not in gaps
    assert any(b["name"] == "db zone" and st["id"] in b["contains"] for b in ir["boundaries"])
    assert not any(b["kind"] == "pci" for b in ir["boundaries"])
    assert not any(e["name"] in ("None",) for e in ir["entities"]) and any(e["name"] == "Stripe API" for e in ir["entities"])
    assert "no target name" in gaps


def test_malformed_overrides_never_crash(tmp_path):                             # robustness#2
    import jsonschema
    app = fx("ov_malformed", "app")
    files = sorted(f for f in os.listdir(fx("ov_malformed", "overrides")) if f != "valid.yaml")
    os.makedirs(tmp_path / "is_a_directory.yaml")
    cases = [fx("ov_malformed", "overrides", f) for f in files if os.path.isfile(fx("ov_malformed", "overrides", f))] + [str(tmp_path / "is_a_directory.yaml")]
    for i, ovf in enumerate(cases):
        out = tmp_path / f"o{i}"
        code, _o, err = run_cli("analyze", app, "--name", "mini", "--overrides", ovf, "--out", str(out))
        name = os.path.basename(ovf)
        if name == "is_a_directory.yaml":
            assert code == 2 and "not a file" in err
            continue
        assert code in (0, 1) and "Traceback" not in err, (name, err)
        ir = json.load(open(out / "model.ir.json"))
        assert not list(jsonschema.Draft202012Validator(_schema()).iter_errors(ir)), name
        mine = [g for g in ir["gaps"] if g.get("path", "").endswith(name) and g["kind"] in ("unresolved", "override_invalid", "override_target_missing")]
        assert mine or name in ("rename_entry_point.yaml", "set_data_class_list.yaml"), name
        assert not any(b["name"] in ("42", 42) or not isinstance(b["kind"], str) for b in ir["boundaries"])
        if name == "rename_entry_point.yaml":
            assert any(p["name"] == "Create order" for p in ir["processes"]) and any(e["path"] == "/orders" for e in ir["entry_points"])
        if name in ("set_data_class_int.yaml", "set_data_class_no_value.yaml"):
            assert next(s for s in ir["stores"] if s["name"] == "Postgres: orders")["origin"] != "declared"
        if name == "rename_no_to.yaml":
            assert any(e["name"] == "api.stripe.com" for e in ir["entities"])
        if name == "latin1.yaml":
            assert len([g for g in ir["gaps"] if g["kind"] == "override_invalid"]) == 1 and code == 1
    from code2design import overrides as ov
    ir = ir_of(app, "mini")
    for doc in ({"rename": [{"target": "POST /orders", "to": "x", "author": "a"}]}, {"set_data_class": [{"target": "Postgres: orders", "value": [1], "author": "a"}]},
                {"add_threat_agent": [{"name": "bot", "access": "anonymous", "entry": {"a": 1}, "author": "a"}]}):
        ov.apply(copy.deepcopy(ir), (doc, []), "o.yaml")


def test_outputs_are_all_or_nothing(tmp_path, monkeypatch):
    from code2design import render
    app = fx("ov_malformed", "app")
    out = tmp_path / "out"
    assert run_cli("analyze", app, "--name", "mini", "--overrides", fx("ov_malformed", "overrides", "valid.yaml"), "--out", str(out))[0] in (0, 1)

    def snap():
        return {os.path.relpath(os.path.join(d, f), out): open(os.path.join(d, f), "rb").read() for d, _s, fs in os.walk(out) for f in fs}
    before = snap()

    def boom(self):
        raise RuntimeError("render failure")
    monkeypatch.setattr(render.View, "stride", boom)
    import pytest
    with pytest.raises(RuntimeError):
        run_cli("analyze", app, "--name", "mini", "--out", str(out))
    assert snap() == before


def test_overrides_rederive_what_synthesis_derives():                           # robustness#5
    from code2design import overrides as ov
    from code2design.lint import lint
    app = fx("ov_rederive", "app")
    base = ir_of(app)

    def run(name):
        doc = __import__("yaml").safe_load(open(fx("ov_rederive", "overrides", name)))
        return ov.apply(copy.deepcopy(base), (doc, []), f"overrides/{name}")
    eps = lambda ir: {e["id"]: f"{e['method']} {e['path']}" for e in ir["entry_points"]}  # noqa: E731
    out = run("suppress_auth.yaml")
    noauth = ir_of(fx("ov_rederive", "app_noauth"))
    weak = lambda ir: sorted(eps(ir)[x] for w in ir["weaknesses"] if w["kind"] == "unauthenticated_entry_point" for x in w["applies_to"])  # noqa: E731
    assert weak(out) == weak(noauth) == ["GET /hc", "POST /api/login", "POST /api/profile"]
    assert not any(t["access"] == "authenticated" for t in out["threat_agents"])
    procs = {p["id"] for p in out["processes"]}
    assert all(f["authentication"] == "none" for f in out["flows"] if f["source"].startswith("ext:") and f["target"] in procs)
    assert weak(run("infra_internal.yaml")) == ["POST /api/profile"] or not [w for w in run("infra_internal.yaml")["weaknesses"] if eps(base).get(w["applies_to"][0]) in ("GET /hc", "POST /api/login")]
    out = run("rename_store.yaml")
    details = [g["detail"] for g in out["gaps"]]
    assert "Question: what is the authentication and encryption of the link to Profile cache?" in details
    assert not any("Redis: profile:*" in d for d in details) and any("Profile cache encrypted at rest" in d for d in details)
    assert not any("Redis: profile:*" in g["detail"] for g in run("suppress_store.yaml")["gaps"])
    out = run("suppress_schema.yaml")
    sch = {s["id"] for s in out["schemas"]}
    assert all((f.get("payload") or {}).get("schema_ref", next(iter(sch), None)) in sch | {None} for f in out["flows"])
    dangling = copy.deepcopy(base)
    f = next(f for f in dangling["flows"] if f.get("payload"))
    f["payload"]["schema_ref"] = "sch:aaaaaaaaaa"
    assert any(r[1] == "dangling-reference" and "schema_ref" in r[3] for r in lint(dangling))


def test_override_target_resolution_is_safe():                                 # robustness#6
    from code2design import overrides as ov
    from code2design.lint import lint
    import datetime
    ir0 = ir_of(fx("ov_targets", "app"))

    def apply(doc):
        return ov.apply(copy.deepcopy(ir0), (doc, []), "overrides.yaml", today=datetime.date(2026, 1, 1))
    out = apply({"suppress": [{"target": "orders", "reason": "schema only", "author": "a"}]})
    assert [f"{e['method']} {e['path']}" for e in out["entry_points"]] == ["POST /orders"]
    assert any("ambiguous" in g["detail"] and "orders" in g["detail"] for g in out["gaps"])
    root = next(p for p in ir0["processes"] if p["level"] == 0)
    out = apply({"suppress": [{"target": root["id"], "reason": "x", "author": "a"}]})
    assert any(p["level"] == 0 for p in out["processes"]) and out["entry_points"] and any(root["name"] in g["detail"] for g in out["gaps"])
    ep = next(e for e in ir0["entry_points"] if e["method"] == "POST")
    out = apply({"add_threat_agent": [{"name": "Partner", "access": "anonymous", "entry": ["POST /orders"], "author": "a"}],
                 "add_asset": [{"name": "Order history", "kind": "data", "data_classes": ["pii"], "held_by": ["Postgres: orders"], "processed_by": ["POST /orders"], "author": "a"}]})
    assert next(t for t in out["threat_agents"] if t["name"] == "Partner")["entry"] == [ep["process"]]
    assert next(a for a in out["assets"] if a["name"] == "Order history")["processed_by"] == [ep["process"]]
    assert not [r for r in lint(out) if r[0] == "error"]
    ir = copy.deepcopy(ir0)
    ir["controls"][0]["applies_to"] = []
    ir["flows"] = [f for f in ir["flows"] if not f["target"].startswith("store:") and not f["source"].startswith("store:")]
    rules = {r[1] for r in lint(ir)}
    assert "orphan-control" in rules and "isolated-node" in rules
    ir["boundaries"][0]["contains"].append(ep["id"])                  # an existing element of the wrong kind
    msgs = [r[3] for r in lint(ir)]
    assert not any("points to missing " + ep["id"] in m for m in msgs)


def test_override_problems_are_reported_and_fail_the_run(tmp_path):            # robustness#7, robustness#14
    from code2design import overrides as ov
    app = fx("ov_silent", "app")
    code, _o, _e = run_cli("analyze", app, "--overrides", fx("ov_silent", "overrides", "valid.yaml"), "--out", str(tmp_path / "v"), "--name", "mini")
    ir = json.load(open(tmp_path / "v" / "model.ir.json"))
    assert code == 0 and ir["stores"] == [] and ir["provenance"].get("overrides_file")
    for case in ("misspelled_op", "op_not_list"):
        code, _o, _e = run_cli("analyze", app, "--overrides", fx("ov_silent", "overrides", f"{case}.yaml"), "--out", str(tmp_path / case), "--name", "mini")
        ir = json.load(open(tmp_path / case / "model.ir.json"))
        assert code == 1 and [s["name"] for s in ir["stores"]] == ["Redis"] and "overrides_file" not in ir["provenance"]
        assert any(r["severity"] == "error" and r["rule"] == "invalid-overrides" for r in json.load(open(tmp_path / case / "lint.json")))
        if case == "misspelled_op":
            assert any("'supress'" in g["detail"] and not os.path.isabs(g["path"]) for g in ir["gaps"])
    code, _o, err = run_cli("analyze", app, "--overrides", fx("ov_silent", "overrides", "does_not_exist.yaml"), "--out", str(tmp_path / "dne"), "--name", "mini")
    assert code == 2 and "does_not_exist.yaml" in err and not os.path.exists(tmp_path / "dne")
    texts = []
    for i in (1, 2):
        d = tmp_path / f"copy{i}" / ("deep/" * i) / "app"
        shutil.copytree(fx("ov_silent", "app_broken"), d)
        code, _o, _e = run_cli("analyze", str(d), "--out", str(tmp_path / f"b{i}"), "--name", "mini")
        assert code == 1
        ir = json.load(open(tmp_path / f"b{i}" / "model.ir.json"))
        g = next(g for g in ir["gaps"] if g["kind"] == "override_invalid")
        assert g["path"] == ".code2design/overrides.yaml" and "\n" not in g["detail"]
        texts.append((open(tmp_path / f"b{i}" / "model.ir.json").read(), open(tmp_path / f"b{i}" / "report.md").read()))
    assert texts[0] == texts[1]
    out = ov.apply(copy.deepcopy(ir_of(app, "mini")), ({"supress": [{"target": "Redis", "author": "a"}]}, []), "o.yaml")
    assert any("supress" in g["detail"] for g in out["gaps"]) and "overrides_file" not in out["provenance"]
    # robustness#14: the documented operation is mark_out_of_scope; an unknown key is reported, the real one greys and leaves the tables
    path = fx("out_of_scope")
    ir = _with_overrides(path, ir_of(path))
    assert any("'out_of_scope'" in g["detail"] for g in ir["gaps"])
    out = ov.apply(copy.deepcopy(ir_of(path)), ({"mark_out_of_scope": [{"target": "POST /items", "reason": "owned by another team", "author": "r"}]}, []), "o.yaml")
    ep = next(e for e in out["entry_points"] if e["path"] == "/items")
    assert ep["id"] in out["provenance"]["scope"]["out_of_scope_elements"]
    from code2design.render import View
    v = View(out)
    handler = v.name(ep["process"])
    assert ":::oos" in v.dfd(1, "L1") or ":::oos" in v.dfd(2, "L2", focus=v.procs[ep["process"]]["parent"])
    stride = v.stride()
    assert f"| {handler} |" not in stride and "Out of scope by team decision" in stride
    assert "Out of scope by team decision" in v.matrix()


def test_override_key_aliases_and_docs_example():                              # standards#12
    import yaml
    ir = _with_overrides(fx("overrides_doc_keys"), ir_of(fx("overrides_doc_keys")))
    assert not [g for g in ir["gaps"] if g["kind"] == "override_target_missing"]
    names = {e["name"] for e in ir["entities"]}
    assert "Notification webhook" in names and "hooks.example.com" not in names
    assert not any(e["path"] == "/health" for e in ir["entry_points"])
    st = next(s for s in ir["stores"] if s["name"] == "Postgres: customers")
    assert st["encryption_at_rest"] == "yes" and st["origin"] == "declared"
    from code2design import overrides as ov
    out = ov.apply(copy.deepcopy(ir_of(fx("overrides_target_keys"))), ({"rename": [{"name": "x", "to": "y", "author": "a"}]}, []), "o.yaml")
    assert any("has no 'target' (found: author, name, to)" in g["detail"] for g in out["gaps"]) and not any("'None'" in g["detail"] for g in out["gaps"])
    design = open(os.path.join(ROOT, "docs", "design.md")).read()
    block = design.split("**Override merge.**")[1].split("```yaml")[1].split("```")[0]
    doc = yaml.safe_load(block)
    for op in ("rename", "suppress", "set_attribute", "set_data_class", "mark_infrastructure"):
        for e in doc[op]:
            assert "target" in e
            t = str(e["target"])
            assert not re.match(r"^[a-z]+:", t) or re.fullmatch(r"(proc|ext|store|flow|ep|bnd|ctl):[a-z2-7]{10}", t)
    assert "generated from" not in design


def test_facts_md_lists_every_field_detectors_emit():
    import ast, glob
    emitted = {}
    for p in glob.glob(os.path.join(ROOT, "code2design", "**", "*.py"), recursive=True):
        for n in ast.walk(ast.parse(open(p).read())):
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "add" and "fact" in ast.unparse(n.func.value).lower() \
                    and n.args and isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str):
                emitted.setdefault(n.args[0].value, set()).update(k.arg for k in n.keywords if k.arg)
    rows = {}
    for line in open(os.path.join(ROOT, "docs", "facts.md")):
        cells = [c.strip() for c in line.split("|")]
        if len(cells) > 4 and re.fullmatch(r"`\w+`", cells[1]) and cells[1].strip("`") not in rows:
            rows[cells[1].strip("`")] = {x.strip() for x in (cells[2] + "," + cells[3]).split(",") if x.strip()}
    from code2design.model import FACT_KINDS
    for kind, fields in emitted.items():
        assert kind in rows and fields <= rows[kind], (kind, sorted(fields - rows.get(kind, set())))
        assert set(FACT_KINDS[kind]) <= rows[kind]


def test_threagile_claims_are_accurate():                                       # standards#11
    for p in ("docs/standards.md", "docs/design.md", "docs/research.md"):
        text = open(os.path.join(ROOT, p)).read()
        for claim in ("Same value sets", "lossless", "Threagile-compatible"):
            assert claim not in text, (p, claim)
    assert "Threagile-compatible" not in _schema()["$defs"]["authentication"]["description"]
    assert "session-id" in open(os.path.join(ROOT, "docs", "standards.md")).read()


# ---------------------------------------------------------------- render, diagrams, consumers
def test_minimal_irs_fail_schema_but_consumers_do_not_crash():                 # standards#2
    from code2design.lint import schema_errors
    from code2design.export_otm import to_otm
    from code2design.export_sarif import to_sarif
    from code2design.render import View
    from code2design.diff import markdown
    load = lambda n: json.load(open(fx("minimal_irs", n)))  # noqa: E731
    ent = load("entity_no_identity.ir.json")
    assert any("identity" in m for _p, m in schema_errors(ent))
    assert any("data_class" in m for _p, m in schema_errors(load("head_schema_field_no_class.ir.json")))
    otm = to_otm(ent)
    assert any(c["id"].startswith("ext:") for c in otm["components"])
    to_sarif(ent)
    v = View(ent)
    for text in (v.dfd(0, "x"), v.dfd(1, "x"), v.stride(), v.matrix()):
        assert isinstance(text, str)
    assert "User" in markdown(load("base_empty.ir.json"), load("head_schema_field_no_class.ir.json"))
    assert "+ssn" in markdown(load("head_schema_field_no_class.ir.json"), load("head2_schema_field_added.ir.json"))


def test_diagram_budgets_hold_and_omissions_are_visible(tmp_path):              # standards#10
    out = tmp_path / "o"
    run_cli("analyze", fx("many_routes"), "--out", str(out), "--name", "many_routes")
    diag = out / "diagrams"
    for fn in sorted(os.listdir(diag)):
        if not fn.startswith("dfd-"):
            continue
        t = open(diag / fn).read().split("subgraph legend")[0]
        nodes = set(re.findall(r'^\s+((?:proc|ext|store)_\w+)\s*[\(\[]', t, re.M))
        edges = re.findall(r'^\s+(\S+) (?:-->|-\.->)\|.*\| (\S+)$', t, re.M)
        assert len(nodes) <= 25 and len(edges) <= 40, fn
        if len(nodes) > 1:
            assert nodes <= {a for a, _ in edges} | {b for _, b in edges}, fn
        assert "%% " not in "".join(l for l in t.splitlines()[1:] if "omitted" in l)
    l2 = open(next(diag / f for f in os.listdir(diag) if f.startswith("dfd-l2-"))).read()
    assert "(+" in l2 and "(+N)" in l2
    report = open(out / "report.md").read()
    flows = [f for f in os.listdir(diag) if f.startswith("flow-")]
    assert len(flows) == 40 and "40 of 42 entry points have a sequence diagram" in report
    assert "no sequence diagram (2)" in report and "GET /r41" in report and "GET /r42" in report


def test_edge_budget_keeps_one_edge_per_node(monkeypatch):
    from code2design import render
    ir = ir_of(fx("many_routes"), "many_routes")
    v = render.View(ir)
    ext = ir["entities"][0]["id"]
    a, b, c = sorted(p["id"] for p in ir["processes"] if p["level"] == 2)[:3]
    f = ir["flows"][0]
    rolled = OrderedDict([((ext, a), [f] * 5), ((ext, b), [f] * 5), ((a, b), [f] * 5), ((b, a), [f] * 5), ((ext, c), [f])])
    monkeypatch.setattr(render, "EDGE_BUDGET", 4)
    text = v._emit("t", rolled, {ext, a, b, c}, {}, v._node_with_count)
    drawn = [l for l in text.splitlines() if "-->" in l]
    assert len(drawn) == 4 and any(l.endswith(c.replace(":", "_")) for l in drawn)      # the light edge of c survives
    assert "note_omitted" in text and "1 lower-weight flows not drawn" in text


def test_analyze_never_deletes_files_it_did_not_write(tmp_path):                # robustness#0
    work = tmp_path / "w"
    shutil.copytree(fx("handwritten_docs"), work)
    hand = {f: open(work / "docs" / "diagrams" / f, "rb").read() for f in os.listdir(work / "docs" / "diagrams")}
    assert run_cli("analyze", str(work), "--out", str(work / "docs"), "--name", "handdocs")[0] in (0, 1)
    after = os.listdir(work / "docs" / "diagrams")
    for f, b in hand.items():
        assert open(work / "docs" / "diagrams" / f, "rb").read() == b
    assert "dfd-l0.mmd" in after and "dfd-l1.mmd" in after and any(re.match(r"flow-[a-z2-7]{10}\.mmd", f) for f in after)
    # stale cleanup still works: a route removed between runs loses its sequence diagram
    app = work / "src" / "app.js"
    app.write_text(app.read_text().replace("app.listen", "app.get('/b', (req, res) => res.send('b'));\napp.listen"))
    run_cli("analyze", str(work), "--out", str(work / "docs"), "--name", "handdocs")
    two = {f for f in os.listdir(work / "docs" / "diagrams") if f.startswith("flow-") and f not in hand}
    app.write_text(app.read_text().replace("app.get('/b', (req, res) => res.send('b'));\n", ""))
    run_cli("analyze", str(work), "--out", str(work / "docs"), "--name", "handdocs")
    one = {f for f in os.listdir(work / "docs" / "diagrams") if f.startswith("flow-") and f not in hand}
    assert len(two) == 2 and len(one) == 1 and one < two
    for f, b in hand.items():
        assert open(work / "docs" / "diagrams" / f, "rb").read() == b
    # a hand-written report.md in a folder code2design never wrote to is not overwritten without --force
    other = tmp_path / "other"
    os.makedirs(other)
    (other / "report.md").write_text("mine")
    code, _o, err = run_cli("analyze", str(work), "--out", str(other), "--name", "handdocs")
    assert code == 2 and "--force" in err and (other / "report.md").read_text() == "mine"
    assert run_cli("analyze", str(work), "--out", str(other), "--name", "handdocs", "--force")[0] in (0, 1)



# ---------------------------------------------------------------- CLI inputs
def test_cli_reports_bad_inputs_without_tracebacks(tmp_path):                  # robustness#12
    app = tmp_path / "app"
    os.makedirs(app)
    (app / "server.js").write_text("const express = require('express');\nconst app = express();\napp.get('/orders', (req, res) => res.send('ok'));\napp.listen(3000);\n")
    (app / "package.json").write_text('{"dependencies": {"express": "4"}}')
    (tmp_path / "notjson.md").write_text("# hi")
    (tmp_path / "afile.txt").write_text("x")
    ex = tmp_path / "ex"
    assert run_cli("analyze", str(app), "--out", str(ex), "--name", "ex")[0] in (0, 1)
    T = str(tmp_path)
    for argv, bad in ((["verify", T + "/nonexistent.json", "--repo", str(app)], "nonexistent.json"), (["lint", T + "/notjson.md"], "notjson.md"),
                      (["diff", str(ex), str(ex / "model.ir.json")], str(ex)), (["export", T + "/nonexistent.json"], "nonexistent.json"),
                      (["analyze", str(app), "--out", T + "/afile.txt"], "afile.txt"), (["verify", str(ex / "model.ir.json"), "--repo", str(app / "server.js")], "server.js")):
        code, _o, err = run_cli(*argv)
        assert code == 2 and err.startswith("code2design: ") and bad in err and "Traceback" not in err, argv
    shutil.move(str(app / "server.js"), str(tmp_path / "s.js"))
    os.makedirs(app / "server.js")
    code, out, _e = run_cli("verify", str(ex / "model.ir.json"), "--repo", str(app))
    assert code == 1 and "- missing: entry_point GET /orders (server.js)" in out


def test_cli_validates_models_before_export(tmp_path):                         # robustness#3
    base = ir_of(fx("ir_variants", "repo"), "mini")
    handler = next(p["id"] for p in base["processes"] if p["level"] == 2)
    variants = {
        "no_identity": lambda ir: ir["entities"][0].pop("identity"),
        "sev_critical": lambda ir: ir["weaknesses"][0].update(severity="critical"),
        "custom_kind": lambda ir: ir["weaknesses"][0].update(kind="sql_injection", cwe="CWE-89"),
        "stride_lower": lambda ir: ir["weaknesses"][0].update(stride=["s", "e"]),
        "no_commit": lambda ir: ir["provenance"].pop("commit"),
        "missing_collections": lambda ir: (ir.pop("assets"), ir.pop("threat_agents")),
        "wk_no_evidence": lambda ir: ir["weaknesses"][0].update(evidence=[]),
        "dangling_flow": lambda ir: ir.update(processes=[p for p in ir["processes"] if p["id"] != handler]),
        "v01": lambda ir: ir.update(version="0.1"),
    }
    bp = tmp_path / "base.json"
    bp.write_text(json.dumps(base))
    for name, fn in variants.items():
        ir = json.loads(json.dumps(base))
        fn(ir)
        p = tmp_path / f"{name}.json"
        p.write_text(json.dumps(ir))
        results = {"lint": run_cli("lint", str(p)), "otm": run_cli("export", str(p), "--format", "otm"),
                   "sarif": run_cli("export", str(p), "--format", "sarif", "--repo-url", "https://x.invalid/r"), "diff": run_cli("diff", str(bp), str(p))}
        for k, (code, out, err) in results.items():
            assert "Traceback" not in err + out, (name, k)
        if name == "v01":
            assert all(c == 2 and "Re-run analyze" in e for c, _o, e in results.values())
            continue
        assert results["lint"][0] == 1 and results["otm"][0] == 2 and results["sarif"][0] == 2, name
        if name in ("wk_no_evidence", "dangling_flow"):
            code, out, _e = run_cli("export", str(p), "--format", "otm", "--force")
            otm = json.loads(out)
            ids = {c["id"] for c in otm["components"]}
            assert code == 0 and all(d["source"] in ids and d["destination"] in ids for d in otm["dataflows"])
            code, out, _e = run_cli("export", str(p), "--format", "sarif", "--force", "--sarif-review")
            assert code == 0 and json.loads(out)["runs"][0]["results"]


def test_otm_repository_url_comes_from_the_git_remote(tmp_path):              # standards#13 (2)
    repo = _git_repo(tmp_path)
    subprocess.run(["git", "-C", str(repo), "remote", "add", "origin", "https://user:s3cr3tT0ken@github.com/example-org/shop-svc.git"], check=True)
    out = tmp_path / "o"
    run_cli("analyze", str(repo), "--out", str(out), "--name", "shop")
    otm = json.load(open(out / "model.otm.json"))
    assert otm["representations"][0]["repository"]["url"] == "https://github.com/example-org/shop-svc.git"
    assert "s3cr3tT0ken" not in open(out / "model.ir.json").read() + open(out / "model.otm.json").read()
    plain = tmp_path / "plain"
    shutil.copytree(fx("otm_shop"), plain)
    run_cli("analyze", str(plain), "--out", str(tmp_path / "p"), "--name", "shop")
    otm = json.load(open(tmp_path / "p" / "model.otm.json"))
    ir = json.load(open(tmp_path / "p" / "model.ir.json"))
    assert all((r.get("repository") or {}).get("url") != ir["provenance"]["generated_from"] for r in otm["representations"])
