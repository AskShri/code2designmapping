"""Alignment with Black Duck's threat-modeling approach (docs/threat-modeling-alignment.md)."""
import copy, csv, io, json, os, shutil, subprocess, sys
from conftest import ROOT, EXAMPLE
from helpers import model
from code2design import trace
from code2design.model import is_secret_name

FX2 = os.path.join(ROOT, "tests", "fixtures2")


def rows_by(ir):
    agents = {a["id"]: a["name"] for a in ir["threat_agents"]}
    assets = {a["id"]: a["name"] for a in ir["assets"]}
    return {(agents[r["agent_id"]], assets[r["asset_id"]]): r for r in trace.matrix_rows(ir)}


def test_matrix_control_status_vocabulary():
    r = rows_by(model(EXAMPLE))
    authed = r[("Authenticated HTTP caller", "Personal data (PII)")]
    assert authed["control_status"] == "MISSING" and authed["verdict_code"] == "authn_only"
    anon = r[("Anonymous HTTP caller", "Personal data (PII)")]
    assert anon["control_status"] == "UNVERIFIED" and anon["blocking_control_ids"]
    third = r[("Compromised external service", "Secret STRIPE_SECRET_KEY")]
    assert third["attack_surface"]["kind"] == "outbound_response"


def test_flow_mode_never_passes_through_a_store():
    ir = model(EXAMPLE)
    t = trace.Tracer(ir, "flow")
    stores = {s["id"] for s in ir["stores"]}
    for r in trace.matrix_rows(ir):
        assert not any(x in stores for x in r["path_ids"][:-1]), r["path_ids"]   # a store may only end a path
    assert t.mode == "flow"


def test_row_ids_stable_and_csv_human_columns_empty():
    ir = model(EXAMPLE)
    a, b = trace.matrix_rows(ir), trace.matrix_rows(copy.deepcopy(ir))
    assert [r["row_id"] for r in a] == [r["row_id"] for r in b]
    out = trace.csv_rows(ir, a)
    assert list(out[0]) == trace.CSV_COLUMNS
    for row in out:
        for col in ("attack", "impact", "attack_vector", "discoverability", "probability", "analyst_judgement", "mitigation"):
            assert row[col] == ""                                 # left to the team, never invented


def test_threat_model_diagram_contents():
    from code2design.render import View
    ir = model(EXAMPLE)
    text = View(ir).threat_model(None, "t")
    for g in trace.agent_groups(ir).values():
        assert g[0]["name"] in text
    assert "A2 PII" in text and "missing control:" in text and "⟨C" in text
    assert "lg_o" not in text                                   # legend lists only notations used


def _cli(*args):
    env = dict(os.environ, PYTHONPATH=ROOT)
    return subprocess.run([sys.executable, "-m", "code2design", *args], capture_output=True, text=True, env=env, cwd=ROOT)


def test_add_control_assess_and_scope_overrides(tmp_path):
    repo = tmp_path / "app"
    shutil.copytree(EXAMPLE, repo)
    (repo / ".code2design" / "overrides.yaml").write_text("""
add_control:
  - name: gateway-policy
    kind: authz
    applies_to: ["POST /orders", "GET /orders/{id}"]
    author: a
assess:
  - agent: Anonymous HTTP caller
    asset: Personal data (PII)
    status: control_halts_agent
    path_fingerprint: "sha256:0000"
    author: a
mark_out_of_scope:
  - target: "Redis: order:*"
    reason: managed cache, reviewed separately
    author: a
""")
    out = tmp_path / "out"
    r = _cli("analyze", str(repo), "--out", str(out), "--name", "orders")
    assert r.returncode == 0, r.stderr
    ir = json.load(open(out / "model.ir.json"))
    rows = rows_by(ir)
    assert rows[("Authenticated HTTP caller", "Personal data (PII)")]["control_status"] != "MISSING"   # declared authz now stops it
    a = ir["assessments"][0]
    assert a["stale"] is True and any(g["kind"] == "assessment_stale" for g in ir["gaps"])           # judged path changed
    assert ir["provenance"]["scope"]["out_of_scope_elements"] and ":::oos" in (out / "diagrams" / "dfd-l1.mmd").read_text()
    m = json.load(open(out / "traceability-matrix.json"))
    assert m["reach_mode"] == "flow" and len(m["rows"]) == len(ir["threat_agents"]) * len(ir["assets"])
    header = next(csv.reader(io.StringIO((out / "traceability-matrix.csv").read_text())))
    assert header == trace.CSV_COLUMNS
    report = (out / "report.md").read_text()
    assert report.index("## Threat model status") < report.index("## Scope") < report.index("## Inputs (data gathering)") < report.index("## Coverage")
    assert "not performed by the tool" in report and "### Third-party components" in report


def test_revisit_triggers_and_exit_code(tmp_path):
    from code2design.diff import revisit_triggers
    base = model(EXAMPLE)
    assert not any(revisit_triggers(base, copy.deepcopy(base)).values())
    head = copy.deepcopy(base)
    extra = copy.deepcopy(head["entry_points"][0]); extra["id"], extra["path"] = "ep:aaaaaaaaaa", "/refunds"
    head["entry_points"].append(extra)
    t = revisit_triggers(base, head)
    assert t["attack_surface"] and not t["threat_agents"]
    (tmp_path / "b.json").write_text(json.dumps(base)); (tmp_path / "h.json").write_text(json.dumps(head))
    assert _cli("diff", str(tmp_path / "b.json"), str(tmp_path / "b.json"), "--fail-on-revisit").returncode == 0
    r = _cli("diff", str(tmp_path / "b.json"), str(tmp_path / "h.json"), "--fail-on-revisit")
    assert r.returncode == 3 and "Attack surface changed: yes" in r.stdout


def test_compose_networks_become_nested_zones(tmp_path):
    (tmp_path / "backend").mkdir()
    (tmp_path / "backend" / "package.json").write_text('{"name": "backend", "dependencies": {"express": "4", "mongoose": "8"}}')
    (tmp_path / "backend" / "server.js").write_text("const express = require('express');\nconst mongoose = require('mongoose');\n"
                                                    "const Todo = mongoose.model('Todo', new mongoose.Schema({ title: String }));\nconst app = express();\n"
                                                    "app.get('/todos', async (req, res) => res.json(await Todo.find()));\napp.listen(3000);\n")
    (tmp_path / "compose.yaml").write_text("services:\n  backend:\n    build: backend\n    ports: ['3000:3000']\n    networks: [front, back]\n"
                                           "  mongo:\n    image: mongo:7\n    networks: [back]\nnetworks:\n  front:\n  back:\n")
    from code2design.pipeline import analyze
    ir = analyze(str(tmp_path))[3]
    kinds = {b["name"]: b for b in ir["boundaries"]}
    assert "network: back" in kinds and "network: front" in kinds and "Internet" in kinds
    assert kinds["container: mongo"].get("parent") == kinds["network: back"]["id"]   # one network: nested
    assert "parent" not in kinds["container: backend"]                               # two networks: bridges them


def test_privileged_functions_only_from_authorization_controls():
    ir = model(os.path.join(FX2, "spring_sec"))
    priv = [a for a in ir["assets"] if a["kind"] == "privileged_function"]
    assert len(priv) == 1 and "hasRole" in priv[0]["name"]
    assert not [a for a in model(os.path.join(FX2, "gin_group_mw"))["assets"] if a["kind"] == "privileged_function"]   # authn only: none


def test_canonical_agent_classes():
    classes = {a["name"]: a.get("canonical_class") for a in model(EXAMPLE)["threat_agents"]}
    assert classes["Anonymous HTTP caller"] == "unauthorized_external"
    assert classes["Authenticated HTTP caller"] == "authorized_external"
    assert classes["Compromised external service"] == "third_party_dependency"


def test_secret_names_exclude_configuration_of_secrets():
    for n in ("ACCESS_TOKEN_EXPIRE_MINUTES", "EMAIL_RESET_TOKEN_EXPIRE_HOURS", "ALLOYDB_SECRET_NAME", "AWS_ACCESS_KEY_ID"):
        assert not is_secret_name(n), n
    for n in ("STRIPE_SECRET_KEY", "JWT_SECRET", "AWS_SECRET_ACCESS_KEY", "DB_PASSWORD"):
        assert is_secret_name(n), n
