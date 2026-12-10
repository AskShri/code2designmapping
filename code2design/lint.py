"""DFD lint. Structural rules are errors (the IR is inconsistent and the run fails); security rules
are warnings or info (the design has a question the team should answer).

The first rule is schema validation against schema/dfd-ir.schema.json (a dependency-free validator
for the keywords the schema uses). It is blocking: an IR that violates the schema gets only `schema`
error rows, because every other rule and every renderer assumes a valid IR."""
import json, os, re
from .model import BLOCKING_KINDS, SENSITIVE_CLASSES

COLLECTIONS = ("processes", "entities", "stores", "boundaries", "flows", "entry_points", "controls", "weaknesses", "schemas", "assets", "threat_agents")
SINGULAR = {"processes": "process", "entities": "entity", "stores": "store", "boundaries": "boundary", "flows": "flow", "entry_points": "entry point",
            "controls": "control", "weaknesses": "weakness", "schemas": "schema", "assets": "asset", "threat_agents": "threat agent"}
WEAKNESS_LINT = {"high": "warning", "medium": "warning", "low": "info", "info": None}
SCHEMA_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "schema", "dfd-ir.schema.json")
MAX_SCHEMA_ERRORS = 50
_SCHEMA = []


def ir_schema():
    """The IR schema, or None when the package is installed without it."""
    if not _SCHEMA:
        try:
            with open(SCHEMA_PATH, encoding="utf-8") as fh:
                _SCHEMA.append(json.load(fh))
        except (OSError, ValueError):
            _SCHEMA.append(None)
    return _SCHEMA[0]


_TYPES = {"string": str, "object": dict, "array": list, "boolean": bool, "null": type(None)}


def _is(v, t):
    if t == "integer":
        return isinstance(v, int) and not isinstance(v, bool)
    if t == "number":
        return isinstance(v, (int, float)) and not isinstance(v, bool)
    return isinstance(v, _TYPES[t])


def schema_errors(inst, schema=None, limit=MAX_SCHEMA_ERRORS):
    """[(json path, message)] for `inst` against the IR schema (JSON Schema 2020-12 subset: $ref, allOf,
    if/then, type, enum, const, pattern, required, properties, additionalProperties,
    unevaluatedProperties false, items, minItems, minimum, maximum)."""
    root = schema or ir_schema()
    if root is None:
        return []
    errs = []

    def resolve(s):
        while "$ref" in s:
            ref = s["$ref"]
            node = root
            for part in ref.lstrip("#/").split("/"):
                node = node[part]
            s = {**node, **{k: v for k, v in s.items() if k != "$ref"}}
        return s

    def evaluated(s, v):
        s = resolve(s)
        names = set(s.get("properties", {}))
        for sub in s.get("allOf", []):
            names |= evaluated(sub, v)
        if "if" in s and "then" in s and ok(s["if"], v):
            names |= evaluated(s["then"], v)
        return names

    def ok(s, v):
        mark = len(errs)
        check(s, v, "", quiet=True)
        good = len(errs) == mark
        del errs[mark:]
        return good

    def check(s, v, path, quiet=False):
        if len(errs) >= limit and not quiet:
            return
        s = resolve(s)
        where = path or "(root)"

        def err(msg):
            errs.append((where, msg))
        t = s.get("type")
        if t is not None and not any(_is(v, x) for x in (t if isinstance(t, list) else [t])):
            err(f"{json.dumps(v)[:60]} is not of type {t}")
            return
        if "enum" in s and v not in s["enum"]:
            err(f"{json.dumps(v)[:60]} is not one of {', '.join(map(str, s['enum']))}")
        if "const" in s and v != s["const"]:
            err(f"{json.dumps(v)[:60]} must be {json.dumps(s['const'])}")
        if "pattern" in s and isinstance(v, str) and not re.search(s["pattern"], v):
            err(f"{json.dumps(v)[:60]} does not match {s['pattern']}")
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            if "minimum" in s and v < s["minimum"]:
                err(f"{v} is less than {s['minimum']}")
            if "maximum" in s and v > s["maximum"]:
                err(f"{v} is greater than {s['maximum']}")
        if isinstance(v, list):
            if "minItems" in s and len(v) < s["minItems"]:
                err(f"needs at least {s['minItems']} item(s)")
            if "items" in s:
                for i, x in enumerate(v):
                    check(s["items"], x, f"{path}[{i}]", quiet)
        if isinstance(v, dict):
            for r in s.get("required", []):
                if r not in v:
                    err(f"'{r}' is required")
            props = s.get("properties", {})
            for k, x in v.items():
                sub = f"{path}.{k}" if path else k
                if k in props:
                    check(props[k], x, sub, quiet)
                elif s.get("additionalProperties") is False:
                    errs.append((sub, "is not an allowed property"))
                elif isinstance(s.get("additionalProperties"), dict):
                    check(s["additionalProperties"], x, sub, quiet)
            if s.get("unevaluatedProperties") is False:
                known = evaluated(s, v)
                for k in v:
                    if k not in known:
                        errs.append((f"{path}.{k}" if path else k, "is not an allowed property"))
        for sub in s.get("allOf", []):
            check(sub, v, path, quiet)
        if "if" in s and "then" in s and ok(s["if"], v):
            check(s["then"], v, path, quiet)
    check(root, inst, "")
    seen, out = set(), []
    for e in errs:
        if e not in seen:
            seen.add(e); out.append(e)
    return out[:limit]


def lint(ir, matrix_rows=None):
    """[(severity, rule, id, message)], errors first. Schema violations are errors; the other rules
    still run on a schema-invalid IR as far as its shape allows."""
    bad = [("error", "schema", path, msg) for path, msg in schema_errors(ir)]
    if ir_schema() is None:                       # an install without schema/ must not look like a clean pass
        bad.append(("info", "schema-unavailable", "-", f"schema file not found at {SCHEMA_PATH}; schema validation skipped"))
    if not bad:
        return _rules(ir, matrix_rows)
    try:
        rest = _rules(ir, matrix_rows)
    except Exception:                     # the IR is too malformed for the structural rules
        rest = []
    order = {"error": 0, "warning": 1, "info": 2}
    return sorted(set(bad + rest), key=lambda r: (order[r[0]], r[1], r[2], r[3]))


def _rules(ir, matrix_rows=None):
    out = []
    ids = {n["id"]: n for k in COLLECTIONS for n in ir.get(k, [])}
    procs = {p["id"]: p for p in ir["processes"]}

    def kind_of(target):
        return next((SINGULAR[k] for k in COLLECTIONS if any(n["id"] == target for n in ir[k])), "element")

    def ref(owner, field, target, allowed):
        if target not in ids:
            out.append(("error", "dangling-reference", owner["id"], f"{field} of {owner.get('name') or owner['id']} points to missing {target}"))
        elif not target.startswith(allowed):
            want = " or ".join(a.rstrip(":") for a in (allowed if isinstance(allowed, tuple) else (allowed,)))
            out.append(("error", "wrong-reference-kind", owner["id"], f"{field} of {owner.get('name') or owner['id']} points to {target}, which is a {kind_of(target)}, not {want}"))

    def kind(i):
        return i.split(":")[0]
    for k in COLLECTIONS:
        for n in ir[k]:
            if k != "schemas" and not n.get("evidence"):
                out.append(("error", "no-evidence", n["id"], f"{SINGULAR[k]} {n.get('name', n['id'])} has no evidence"))
            if n.get("origin") == "inferred" and "confidence" not in n:
                out.append(("error", "inferred-without-confidence", n["id"], "inferred element lacks confidence"))
    for p in ir["processes"]:
        if p.get("parent"):
            ref(p, "parent", p["parent"], "proc:")
            if p["parent"] in procs and procs[p["parent"]]["level"] >= p["level"]:
                out.append(("error", "level-order", p["id"], f"process {p['name']} (L{p['level']}) has a parent at L{procs[p['parent']]['level']}"))
        elif p["level"] != 0:
            out.append(("error", "orphan-process", p["id"], f"process {p['name']} at L{p['level']} has no parent"))
    for f in ir["flows"]:
        if f["source"] not in ids or f["target"] not in ids:
            out.append(("error", "dangling-flow", f["id"], "flow endpoint missing"))
            continue
        for c in f["controls"]:
            ref(f, "controls", c, "ctl:")
        for pk in ("payload", "response_payload"):
            if (f.get(pk) or {}).get("schema_ref"):
                ref(f, f"{pk}.schema_ref", f[pk]["schema_ref"], "sch:")
        for b in f["crosses_boundary"]:
            ref(f, "crosses_boundary", b, "bnd:")
        ks = (kind(f["source"]), kind(f["target"]))
        if ks == ("store", "store"):
            out.append(("error", "store-to-store", f["id"], "a process must mediate between stores"))
        if ks == ("ext", "ext"):
            out.append(("error", "entity-to-entity", f["id"], "a process must mediate between external entities"))
        names = f"{ids[f['source']].get('name')} -> {ids[f['target']].get('name')}"
        if f["crosses_boundary"] and kind(f["source"]) == "ext" and not any(ids[c]["kind"] in BLOCKING_KINDS for c in f["controls"] if c in ids):
            out.append(("warning", "unauthenticated-crossing", f["id"], f"inbound flow crosses a boundary without authentication: {names}"))
        if f["crosses_boundary"] and f["protocol"] != "in_process" and (f["authentication"] == "unknown" or f["encryption"] == "unknown") and not (kind(f["source"]) == "ext" and f["authentication"] != "unknown"):
            out.append(("info", "unknown-link-attributes", f["id"], f"{names}: authentication={f['authentication']}, encryption={f['encryption']}"))
        if f.get("payload") and any(c in f["payload"].get("data_classes", []) for c in SENSITIVE_CLASSES) and f["encryption"] == "none" and f["protocol"] != "in_process":
            out.append(("warning", "sensitive-over-plaintext", f["id"], f"{', '.join(f['payload']['data_classes'])} over {f['protocol']} with encryption=none: {names}"))
    deg_in, deg_out = {}, {}
    for f in ir["flows"]:
        deg_out[f["source"]] = deg_out.get(f["source"], 0) + 1
        deg_in[f["target"]] = deg_in.get(f["target"], 0) + 1
    for p in ir["processes"]:
        if p["level"] == 2 and (deg_in.get(p["id"], 0) == 0) != (deg_out.get(p["id"], 0) == 0):
            out.append(("info", "black-hole-or-miracle", p["id"], f"process {p['name']} has only {'inputs' if deg_in.get(p['id']) else 'outputs'}; a detector may be missing"))
    for b in ir["boundaries"]:
        for x in b["contains"]:
            ref(b, "contains", x, ("proc:", "store:", "ext:"))
    for a in ir["assets"]:
        for x in a["held_by"] + a["processed_by"]:
            ref(a, "held_by/processed_by", x, ("proc:", "store:", "ext:"))
    for t in ir["threat_agents"]:
        for x in t["entry"]:
            ref(t, "entry", x, ("proc:", "store:", "ext:"))
        if t.get("location"):
            ref(t, "location", t["location"], "bnd:")
    for ep in ir["entry_points"]:
        ref(ep, "process", ep["process"], "proc:")
        for c in ep["controls"]:
            ref(ep, "controls", c, "ctl:")
        for x in ep.get("reaches", []) + ep.get("call_chain", []):
            ref(ep, "reaches/call_chain", x, ("proc:", "store:", "ext:"))
    for c in ir["controls"]:
        for x in c["applies_to"]:
            ref(c, "applies_to", x, "ep:")
        if not c["applies_to"]:
            out.append(("warning", "orphan-control", c["id"], f"control {c['name']} ({c['kind']}) applies to no entry point"))
    touched = {f[end] for f in ir["flows"] for end in ("source", "target")}
    for k in ("stores", "entities"):
        for n in ir[k]:
            if n["id"] not in touched:
                out.append(("warning", "isolated-node", n["id"], f"{SINGULAR[k]} {n['name']} has no flows"))
    for g in ir["gaps"]:
        if g["kind"] == "override_invalid":
            out.append(("error", "invalid-overrides", g.get("path", "-"), " ".join(g["detail"].split())))
    for w in ir["weaknesses"]:
        for x in w["applies_to"]:
            ref(w, "applies_to", x, ("proc:", "store:", "ext:", "ep:"))
        sev = WEAKNESS_LINT.get(w["severity"])
        if sev and w["evidence"]:
            ev = w["evidence"][0]
            out.append((sev, f"weakness-{w['kind'].replace('_', '-')}", w["id"], f"{w['cwe']} {w['name']} ({ev['path']}:{ev['start_line']})"))
    for a in ir.get("assessments", []):
        ref(a, "agent", a["agent"], "agent:")
        ref(a, "asset", a["asset"], "asset:")
    # Black Duck: an asset an agent reaches with no stopping control is a missing control (the gap is the unit of record)
    from . import trace
    rows = matrix_rows if matrix_rows is not None else trace.matrix_rows(ir)
    groups = trace.agent_groups(ir)
    group_of = {m["id"]: gk for gk, ms in groups.items() for m in ms}
    assessed = {a["row_id"] for a in ir.get("assessments", []) if not a.get("stale")}
    seen = set()
    for r in rows:
        if r["control_status"] != "MISSING" or r["row_id"] in assessed:
            continue
        key = (group_of.get(r["agent_id"]), r["asset_id"])
        if key in seen:
            continue
        seen.add(key)
        ag, asset = ids.get(r["agent_id"], {}), ids.get(r["asset_id"], {})
        out.append(("warning", "asset-without-control", r["asset_id"], f"{ag.get('name')} reaches {asset.get('name')} with no control that stops it (row {r['row_id']})"))
    # Black Duck adds application-specific agents only when they create new rows
    sig = {}
    for r in rows:
        sig.setdefault(r["agent_id"], []).append((r["asset_id"], r["control_status"], tuple(r["path_ids"][1:])))
    for t in ir["threat_agents"]:
        if t.get("origin") != "declared":
            continue
        mine = sorted(sig.get(t["id"], []))
        if mine and any(o["id"] != t["id"] and sorted(sig.get(o["id"], [])) == mine for o in ir["threat_agents"]):
            out.append(("info", "redundant-threat-agent", t["id"], f"declared agent {t['name']} produces the same matrix rows as another agent"))
    order = {"error": 0, "warning": 1, "info": 2}
    return sorted(set(out), key=lambda r: (order[r[0]], r[1], r[2], r[3]))
