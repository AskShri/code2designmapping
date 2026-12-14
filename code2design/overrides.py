"""Human overrides: .code2design/overrides.yaml, applied after synthesis.

Every entry names an author; an optional `expires` date turns it into a gap after that date. Targets
are IDs, exact (case-insensitive) element names, or "METHOD /path" for entry points (`id` and `from`
are accepted as aliases of `target`). Entries that match nothing become `override_target_missing`
gaps, so stale annotations are visible. A name that matches several elements of the kinds an
operation accepts is ambiguous: nothing is applied and the gap lists the IDs to use instead.

Problems with the file itself (not UTF-8, not YAML, not a mapping, an unknown operation, an
operation that is not a list, an entry that is not a mapping or lacks a required key) become
`override_invalid` gaps, which lint reports as errors so the run fails. Values outside the IR's
vocabularies are not written: the entry (or the attribute) is skipped with an `unresolved` gap.
Unquoted YAML yes/no for encryption_at_rest is read as "yes"/"no"; a single string where a list is
expected is read as a one-element list.

After the operations, the passes synthesis derives from the model are re-run for what changed:
unauthenticated-entry-point weaknesses, the authentication of inbound flows, the inferred
authenticated caller, and the open questions about links and encryption at rest.

rename:              [{target, to, author}]
suppress:            [{target, reason, author, expires?}]
set_attribute:       [{target, authentication?, encryption?, encryption_at_rest?, exposure?, author}]
set_data_class:      [{target, value, author}]            # flow payload or store data class
add_boundary:        [{name, kind, contains: [targets], author}]
add_asset:           [{name, kind, data_classes, held_by: [targets], processed_by: [targets], author}]
add_threat_agent:    [{name, access, entry: [targets], passes_controls?, goals?, location?, author}]
mark_infrastructure: [{target, author}]                   # entry point
add_control:         [{name, kind, applies_to: [entry points or flows], conditional?, author}]   # a control code does not show
mark_out_of_scope:   [{target, reason, author}]           # scoping decision; the element is drawn greyed
assess:              [{agent, asset, status, note?, ticket?, path_fingerprint?, author, expires?}]
                     # status: control_halts_agent | control_bypassable | mitigated | accepted | not_applicable
add_threat_agent also takes canonical_class, motivation and capability (free text, never inferred).
"""
import datetime, os
from collections import OrderedDict
import yaml
from .model import sid, span_hash, sorted_by_id, CONTROL_KINDS, BLOCKING_KINDS, WEAKNESSES, SENSITIVE_CLASSES, auth_scheme, requires_auth

ASSESS_STATUSES = ("control_halts_agent", "control_bypassable", "mitigated", "accepted", "not_applicable")
KNOWN_OPS = ("rename", "suppress", "set_attribute", "set_data_class", "mark_infrastructure", "add_boundary", "add_asset", "add_threat_agent",
             "add_control", "mark_out_of_scope", "assess")
# the IR schema's vocabularies an override may write (tests keep them equal to schema/dfd-ir.schema.json)
VOCAB = {
    "authentication": ("none", "credentials", "session_id", "token", "client_certificate", "two_factor", "unknown"),
    "encryption": ("tls", "none", "unknown"),
    "encryption_at_rest": ("yes", "no", "unknown"),
    "exposure": ("public", "internal", "unknown"),
    "data_class": ("public", "internal", "pii", "financial", "health", "credential", "secret", "unknown"),
    "boundary_kind": ("internet", "network_segment", "host", "container", "process", "iam_role", "auth_context", "repository"),
    "asset_kind": ("data", "credential", "key", "privileged_function", "system"),
    "agent_access": ("anonymous", "authenticated", "insider", "third_party", "physical"),
    "control_kind": CONTROL_KINDS,
}
ATTRS = ("authentication", "encryption", "encryption_at_rest", "exposure")
# collections each operation may target
TARGET_KINDS = {
    "rename": ("processes", "entities", "stores", "boundaries", "entry_points", "flows", "controls", "schemas", "assets", "threat_agents", "weaknesses"),
    "suppress": ("processes", "entities", "stores", "boundaries", "entry_points", "flows", "controls", "schemas", "assets", "threat_agents", "weaknesses"),
    "set_attribute": ("processes", "entities", "stores", "flows", "entry_points"),
    "set_data_class": ("flows", "stores"),
    "mark_infrastructure": ("entry_points",),
    "add_boundary": ("processes", "stores", "entities"),
    "add_asset": ("processes", "stores", "entities", "entry_points"),
    "add_threat_agent": ("processes", "stores", "entities", "entry_points"),
    "add_control": ("entry_points", "flows"),
    "mark_out_of_scope": ("processes", "entities", "stores", "boundaries", "entry_points", "flows"),
    "assess_agent": ("threat_agents",),
    "assess_asset": ("assets",),
    "location": ("boundaries",),
}
NAMED = ("processes", "entities", "stores", "boundaries", "assets", "threat_agents", "controls", "schemas")

COLLECTIONS = ("processes", "entities", "stores", "boundaries", "flows", "entry_points", "controls", "weaknesses", "schemas", "assets", "threat_agents")
DET = "overrides@0.6"


def _gap(kind, path, detail, line=None):
    g = OrderedDict(kind=kind, path=path)
    if line:
        g["line"] = line
    g["detail"] = " ".join(str(detail).split())
    return g


def load(path, rel=None):
    """-> ((doc, lines) or None, gaps). `rel` is the repository-relative path written into gaps."""
    rel = rel or os.path.basename(path)
    if not os.path.exists(path):
        return None, []
    if not os.path.isfile(path):
        return None, [_gap("override_invalid", rel, "overrides path is not a file; no override was applied")]
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as e:
        return None, [_gap("override_invalid", rel, f"overrides file is not UTF-8 (byte {e.start}); no override was applied")]
    except OSError as e:
        return None, [_gap("override_invalid", rel, f"overrides file could not be read ({e.strerror}); no override was applied")]
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as e:
        mark = getattr(e, "problem_mark", None)
        line = mark.line + 1 if mark is not None else None
        return None, [_gap("override_invalid", rel, f"overrides file could not be parsed: {getattr(e, 'problem', None) or 'invalid YAML'}" + (f" (line {line})" if line else "") + "; no override was applied", line)]
    if doc is None:
        doc = {}
    if not isinstance(doc, dict):
        return None, [_gap("override_invalid", rel, "overrides file must be a mapping of operation -> list; no override was applied")]
    return (doc, text.splitlines()), []


def recompute_crossings(ir):
    bnd_of = {}
    for b in ir["boundaries"]:
        for x in b["contains"]:
            bnd_of.setdefault(x, set()).add(b["id"])
    for f in ir["flows"]:
        f["crosses_boundary"] = sorted(bnd_of.get(f["source"], set()) ^ bnd_of.get(f["target"], set()))


def _as_list(v):
    """A single scalar where a list is expected is a one-element list; never split a string."""
    if v is None:
        return []
    if isinstance(v, (str, int, float, bool)):
        return [v]
    if isinstance(v, list):
        return v
    return None


def apply(ir, overrides, rel_path, today=None):
    doc, lines = overrides
    gaps = []
    invalid = []                                   # file-level and entry-level structure problems
    today = today or datetime.date.today()
    index, by_name = {}, {}
    for k in COLLECTIONS:
        for n in ir[k]:
            index[n["id"]] = (k, n)
            if isinstance(n.get("name"), str) and n["name"]:
                by_name.setdefault(n["name"].lower(), []).append((k, n))
            if k == "entry_points":
                by_name.setdefault(f"{n['method']} {n['path']}".lower(), []).append((k, n))
    before = _snapshot(ir)

    def line_of(needle):
        needle = str(needle or "")
        return next((i for i, l in enumerate(lines, 1) if needle and needle in l), 1)

    def ev(entry):
        line = line_of(tgt(entry) or entry.get("name"))
        return OrderedDict(path=rel_path, start_line=line, end_line=line, detector=DET, content_hash=span_hash(lines[line - 1:line] or [""]))

    def tgt(entry):
        for k in ("target", "id", "from"):
            if k in entry:
                return entry[k]
        return None

    def label(entry):
        v = tgt(entry)
        return v if v is not None else entry.get("name")

    def bad(op, entry, i, reason):
        invalid.append(_gap("override_invalid", rel_path, f"{op} entry #{i + 1} ('{label(entry)}'): {reason}; ignored", line_of(label(entry))))

    def reject(op, entry, field, value, allowed):
        gaps.append(_gap("unresolved", rel_path, f"{op} override for '{label(entry)}': {field} '{value}' is not one of {', '.join(allowed)}; ignored", line_of(label(entry))))

    def norm(op, entry, field, value, vocab):
        """Value in the IR vocabulary, or None (with a gap)."""
        allowed = VOCAB[vocab]
        if isinstance(value, bool) and "yes" in allowed:
            return "yes" if value else "no"
        if isinstance(value, str) and value.strip().lower() in allowed:
            return value.strip().lower()
        reject(op, entry, field, value, allowed)
        return None

    def resolve(op, target, kinds=None):
        """-> hits, or None when the target is ambiguous (a gap is already recorded)."""
        kinds = kinds or TARGET_KINDS[op]
        if not isinstance(target, (str, int)) or isinstance(target, bool):
            return []
        if target in index:
            return [index[target]] if index[target][0] in kinds else []
        hits = [(k, n) for k, n in by_name.get(str(target).lower(), []) if k in kinds]
        uniq = {n["id"]: (k, n) for k, n in hits}
        if len(uniq) > 1:
            gaps.append(_gap("unresolved", rel_path, f"{op} override target '{target}' is ambiguous: it matches {', '.join(sorted(uniq))}; use one of these IDs; not applied", line_of(target)))
            return None
        return list(uniq.values())

    def check(entry, op):
        if not entry.get("author"):
            gaps.append(_gap("unresolved", rel_path, f"{op} override for '{label(entry)}' has no author; applied anyway"))
        exp = entry.get("expires")
        if exp:
            try:
                exp_d = exp.date() if isinstance(exp, datetime.datetime) else exp if isinstance(exp, datetime.date) else datetime.date.fromisoformat(str(exp))
            except ValueError:
                gaps.append(_gap("unresolved", rel_path, f"{op} override has an unreadable expiry '{exp}'"))
                return
            if exp_d < today:
                gaps.append(_gap("override_target_missing", rel_path, f"{op} override for '{label(entry)}' expired on {exp_d}; applied, needs re-confirmation"))

    def missing(entry, op):
        t = tgt(entry)
        if t is None:
            found = ", ".join(sorted(map(str, entry))) or "nothing"
            invalid.append(_gap("override_invalid", rel_path, f"{op} entry has no 'target' (found: {found}); ignored"))
            return
        gaps.append(_gap("override_target_missing", rel_path, f"{op} override targets '{t}' which does not exist in the model", line_of(t)))

    def declare(n, entry):
        n["origin"] = "declared"
        n.pop("confidence", None); n.pop("rationale", None)
        n["evidence"] = n["evidence"] + [ev(entry)]

    for k in sorted(set(doc) - set(KNOWN_OPS), key=str):
        invalid.append(_gap("override_invalid", rel_path, f"unknown override operation '{k}' (known: {', '.join(KNOWN_OPS)}); its entries were ignored", line_of(f"{k}:")))

    def ops(name):
        v = doc.get(name)
        if v is None:
            return []
        if not isinstance(v, list):
            invalid.append(_gap("override_invalid", rel_path, f"{name}: must be a list of entries, got a {type(v).__name__}; ignored", line_of(f"{name}:")))
            return []
        good = []
        for i, e in enumerate(v):
            if isinstance(e, dict):
                good.append((i, e))
            else:
                invalid.append(_gap("override_invalid", rel_path, f"{name}: entry #{i + 1} is not a mapping (malformed entries were ignored)", line_of(f"{name}:")))
        return good

    def str_field(op, i, e, field):
        v = e.get(field)
        if isinstance(v, str) and v.strip():
            return v
        bad(op, e, i, f"'{field}' must be a non-empty string" + (f", got {type(v).__name__}" if field in e else " and is missing"))
        return None

    def list_field(op, i, e, field):
        v = _as_list(e.get(field))
        if v is None or not all(isinstance(x, (str, int)) and not isinstance(x, bool) for x in v):
            bad(op, e, i, f"'{field}' must be a list of names or IDs")
            return None
        return v

    for i, e in ops("rename"):
        to = e.get("to")
        if not isinstance(to, str) or not to.strip():
            bad("rename", e, i, "rename has no target name ('to' must be a non-empty string)"); continue
        check(e, "rename")
        hits = resolve("rename", tgt(e))
        if hits is None:
            continue
        if not hits:
            missing(e, "rename"); continue
        for k, n in hits:
            if k == "entry_points":                  # an entry point is named by its route; rename its handler
                k, n = index[n["process"]]
            if k == "flows":
                gaps.append(_gap("unresolved", rel_path, f"rename override for '{label(e)}': flows have no name (set their purpose in code); ignored")); continue
            n.setdefault("code_name", n.get("name", ""))
            n["name"] = str(to)
            declare(n, e)
    for i, e in ops("set_attribute"):
        check(e, "set_attribute")
        hits = resolve("set_attribute", tgt(e))
        if hits is None:
            continue
        if not hits:
            missing(e, "set_attribute"); continue
        values = {}
        for attr in ATTRS:
            if attr in e:
                v = norm("set_attribute", e, attr, e[attr], attr)
                if v is not None:
                    values[attr] = v
        for _k, n in hits:
            applied = False
            for attr, v in values.items():
                if attr in n:
                    n[attr] = v; applied = True
            if applied:
                declare(n, e)
    for i, e in ops("set_data_class"):
        if "value" not in e:
            bad("set_data_class", e, i, "'value' is required"); continue
        vals = _as_list(e["value"])
        if vals is None or not vals:
            bad("set_data_class", e, i, "'value' must be a data class or a list of them"); continue
        classes = [c for c in (norm("set_data_class", e, "value", v, "data_class") for v in vals) if c]
        if not classes:
            continue
        check(e, "set_data_class")
        hits = resolve("set_data_class", tgt(e))
        if hits is None:
            continue
        if not hits:
            missing(e, "set_data_class"); continue
        for k, n in hits:
            if k == "flows":
                payload = n.setdefault("payload", OrderedDict(name="declared", data_classes=[]))
                payload["data_classes"] = sorted(set(payload.get("data_classes", [])) | set(classes))
            else:
                n["data_classes"] = sorted(set(n["data_classes"]) | set(classes))
            declare(n, e)
    for i, e in ops("mark_infrastructure"):
        check(e, "mark_infrastructure")
        hits = resolve("mark_infrastructure", tgt(e))
        if hits is None:
            continue
        if not hits:
            missing(e, "mark_infrastructure"); continue
        for _k, n in hits:
            n["infrastructure"] = True
    added_boundary = False
    for i, e in ops("add_boundary"):
        name, contains = str_field("add_boundary", i, e, "name"), list_field("add_boundary", i, e, "contains")
        if name is None or contains is None:
            continue
        kind = norm("add_boundary", e, "kind", e.get("kind", "network_segment"), "boundary_kind")
        if kind is None:
            continue
        check(e, "add_boundary")
        found, ambiguous = set(), False
        for t in contains:
            h = resolve("add_boundary", t)
            ambiguous |= h is None
            found |= {n["id"] for _k, n in h or []}
        if not found:
            if not ambiguous:
                missing(OrderedDict(target=", ".join(map(str, contains))), "add_boundary")
            continue
        bid = sid("bnd", "boundary", kind, name)
        ir["boundaries"] = [b for b in ir["boundaries"] if b["id"] != bid]
        ir["boundaries"].append(OrderedDict(id=bid, identity=["boundary", kind, name], origin="declared", name=name, kind=kind, contains=sorted(found), evidence=[ev(e)]))
        added_boundary = True

    def holders(op, targets):
        out, ambiguous = set(), False
        for t in targets:
            h = resolve(op, t)
            ambiguous |= h is None
            for k, n in h or []:
                out.add(n["process"] if k == "entry_points" else n["id"])   # a route is held by its handler
        return sorted(out), ambiguous
    for i, e in ops("add_asset"):
        name, held_t, proc_t = str_field("add_asset", i, e, "name"), list_field("add_asset", i, e, "held_by"), list_field("add_asset", i, e, "processed_by")
        if name is None or held_t is None or proc_t is None:
            continue
        kind = norm("add_asset", e, "kind", e.get("kind", "data"), "asset_kind")
        dcs = _as_list(e.get("data_classes"))
        if kind is None or dcs is None:
            continue
        classes = sorted({c for c in (norm("add_asset", e, "data_classes", v, "data_class") for v in dcs) if c})
        if dcs and not classes:
            continue
        check(e, "add_asset")
        (held, a1), (proc, a2) = holders("add_asset", held_t), holders("add_asset", proc_t)
        if not held and not proc:
            if not (a1 or a2):
                missing(OrderedDict(target=name), "add_asset")
            continue
        aid = sid("asset", "asset", kind, name)
        ir["assets"] = [a for a in ir["assets"] if a["id"] != aid]
        ir["assets"].append(OrderedDict(id=aid, identity=["asset", kind, name], origin="declared", name=name, kind=kind, data_classes=classes or ["internal"],
                                        held_by=held, processed_by=proc, evidence=[ev(e)]))
    for i, e in ops("add_threat_agent"):
        name, entry_t = str_field("add_threat_agent", i, e, "name"), list_field("add_threat_agent", i, e, "entry")
        passes, goals = list_field("add_threat_agent", i, e, "passes_controls"), list_field("add_threat_agent", i, e, "goals")
        if name is None or entry_t is None or passes is None or goals is None:
            continue
        if e.get("location") is not None and not isinstance(e.get("location"), str):
            bad("add_threat_agent", e, i, "'location' must be the name or ID of a boundary"); continue
        access = norm("add_threat_agent", e, "access", e.get("access", "anonymous"), "agent_access")
        if access is None:
            continue
        passes = [c for c in (norm("add_threat_agent", e, "passes_controls", v, "control_kind") for v in passes) if c]
        check(e, "add_threat_agent")
        entry, ambiguous = holders("add_threat_agent", entry_t)
        if not entry:
            if not ambiguous:
                missing(OrderedDict(target=", ".join(map(str, entry_t))), "add_threat_agent")
            continue
        aid = sid("agent", "agent", access, name)
        ag = OrderedDict(id=aid, identity=["agent", access, name], origin="declared", name=name, access=access)
        if e.get("location"):
            loc = resolve("location", e["location"])
            if loc:
                ag["location"] = loc[0][1]["id"]
            elif loc == []:
                gaps.append(_gap("override_target_missing", rel_path, f"add_threat_agent '{name}': location '{e['location']}' is not a boundary in the model; placed outside every boundary"))
        ag.update(entry=entry, passes_controls=sorted(set(passes)), goals=[str(g) for g in goals], evidence=[ev(e)])
        for k in ("canonical_class", "motivation", "capability"):
            if isinstance(e.get(k), str) and e[k]:
                ag[k] = e[k]
        ir["threat_agents"] = [t for t in ir["threat_agents"] if t["id"] != aid] + [ag]
    for i, e in ops("add_control"):
        # a control the team knows exists but code does not show (a WAF, a gateway policy): it takes part
        # in the traceability matrix like an observed one, marked declared
        name, applies = str_field("add_control", i, e, "name"), list_field("add_control", i, e, "applies_to")
        if name is None or applies is None:
            continue
        kind = norm("add_control", e, "kind", e.get("kind"), "control_kind")
        if kind is None:
            continue
        check(e, "add_control")
        targets, ambiguous = [], False
        for t in applies:
            h = resolve("add_control", t)
            ambiguous |= h is None
            targets += [n for _k, n in h or []]
        if not targets:
            if not ambiguous:
                missing(OrderedDict(target=", ".join(map(str, applies))), "add_control")
            continue
        cid = sid("ctl", "control", kind, "declared", name)
        node = OrderedDict(id=cid, identity=["control", kind, "declared", name], origin="declared", kind=kind, name=name, scope="declared", applies_to=[], evidence=[ev(e)])
        if e.get("conditional"):
            node["conditional"] = True
        ir["controls"] = [c for c in ir["controls"] if c["id"] != cid] + [node]
        procs = {n["process"]: n for n in targets if n["id"].startswith("ep:")}
        for n in targets:
            if n["id"].startswith("ep:"):
                n["controls"] = n["controls"] + [cid] if cid not in n["controls"] else n["controls"]
                node["applies_to"].append(n["id"])
            elif cid not in n["controls"]:
                n["controls"].append(cid)
        for f in ir["flows"]:                    # requests into a guarded entry point pass the control
            if f["target"] in procs and f["source"].startswith("ext:") and cid not in f["controls"]:
                f["controls"].append(cid)
        node["applies_to"] = sorted(set(node["applies_to"]))
    for i, e in ops("mark_out_of_scope"):
        check(e, "mark_out_of_scope")
        hits = resolve("mark_out_of_scope", tgt(e))
        if hits is None:
            continue
        if not hits:
            missing(e, "mark_out_of_scope"); continue
        sc = ir["provenance"].setdefault("scope", OrderedDict())
        for _k, n in hits:
            sc["out_of_scope_elements"] = sorted(set(sc.get("out_of_scope_elements", [])) | {n["id"]})
            sc.setdefault("out_of_scope_reasons", OrderedDict())[n["id"]] = OrderedDict(reason=str(e.get("reason", "")), author=str(e.get("author", "")))
        sc["out_of_scope_reasons"] = OrderedDict(sorted(sc["out_of_scope_reasons"].items()))
    for i, e in ops("assess"):
        # the team's judgement on one matrix row; statuses are outcomes, not scores
        check(e, "assess")
        ag, asset = resolve("assess_agent", e.get("agent")), resolve("assess_asset", e.get("asset"))
        if ag is None or asset is None:
            continue
        if not ag or not asset:
            missing(OrderedDict(target=f"{e.get('agent')} / {e.get('asset')}"), "assess"); continue
        ag, asset = [n for _k, n in ag], [n for _k, n in asset]
        if e.get("status") not in ASSESS_STATUSES:
            gaps.append(_gap("unresolved", rel_path, f"assess: status must be one of {', '.join(ASSESS_STATUSES)}")); continue
        row_id = sid("trace", *ag[0]["identity"], "|", *asset[0]["identity"])
        a = OrderedDict(id=sid("assess", row_id), row_id=row_id, agent=ag[0]["id"], asset=asset[0]["id"], status=e["status"])
        for k in ("note", "ticket", "author", "path_fingerprint"):
            if e.get(k):
                a[k] = str(e[k])
        if e.get("expires"):
            a["expires"] = str(e["expires"])
        a.setdefault("author", "")
        a.update(origin="declared", evidence=[ev(OrderedDict(target=e.get("agent")))])
        ir["assessments"] = sorted([x for x in ir.get("assessments", []) if x["id"] != a["id"]] + [a], key=lambda x: x["id"])

    # suppress last, so the other operations can still name the same elements
    suppressed = set()
    for i, e in ops("suppress"):
        check(e, "suppress")
        hits = resolve("suppress", tgt(e))
        if hits is None:
            continue
        if not hits:
            missing(e, "suppress"); continue
        for k, n in hits:
            if k == "processes" and n.get("level") == 0:
                gaps.append(_gap("unresolved", rel_path, f"suppress override for '{label(e)}': the system process {n['name']} cannot be suppressed; ignored")); continue
            suppressed.add(n["id"])
            if n["id"].startswith("ep:"):
                suppressed.add(n["process"]) if not any(x["process"] == n["process"] and x["id"] != n["id"] for x in ir["entry_points"]) else None
    if suppressed:
        _remove(ir, suppressed)
    if added_boundary or suppressed:
        recompute_crossings(ir)
    _rederive(ir, before)
    for k in COLLECTIONS:
        ir[k] = sorted_by_id(ir[k])
    ir["gaps"] = _questions(ir) + gaps + invalid
    if not invalid:
        ir["provenance"]["overrides_file"] = rel_path
    else:
        ir["provenance"].pop("overrides_file", None)
    return ir


# ================================================================== passes synthesis derives, re-run
def _snapshot(ir):
    return {"eps": {e["id"]: (tuple(e["controls"]), bool(e.get("infrastructure")), e["exposure"], e["protocol"]) for e in ir["entry_points"]},
            "flows": {f["id"]: tuple(f["controls"]) for f in ir["flows"]}}


def _rederive(ir, before):
    """Re-apply synthesis's rules to the elements an override changed, so the model after overrides
    says what synthesis would say for the same state."""
    ctl = {c["id"]: c for c in ir["controls"]}
    eps = {e["id"]: e for e in ir["entry_points"]}
    changed = {i for i, e in eps.items() if before["eps"].get(i) != (tuple(e["controls"]), bool(e.get("infrastructure")), e["exposure"], e["protocol"])}

    def guarded(e):
        return requires_auth([ctl[c]["kind"] for c in e["controls"] if c in ctl])
    # unauthenticated entry points (synth._weaknesses)
    for eid in sorted(changed):
        e = eps[eid]
        wid = sid("wk", "weakness", "unauthenticated_entry_point", eid)
        due = e["protocol"] == "http" and not e.get("infrastructure") and e["exposure"] != "internal" and not guarded(e)
        have = [w for w in ir["weaknesses"] if w["id"] == wid]
        if have and not due and have[0].get("origin") != "declared":
            ir["weaknesses"] = [w for w in ir["weaknesses"] if w["id"] != wid]
        elif due and not have:
            cwe, sev, stride, _t = WEAKNESSES["unauthenticated_entry_point"]
            ir["weaknesses"].append(OrderedDict(id=wid, identity=["weakness", "unauthenticated_entry_point", eid], origin="observed", kind="unauthenticated_entry_point",
                                                name=f"no authentication control detected on {e['method']} {e['path']}", severity=sev, cwe=cwe, stride=list(stride),
                                                applies_to=[eid], evidence=list(e["evidence"])[:6]))
    # authentication of inbound flows whose controls changed (synth._inbound)
    for f in ir["flows"]:
        if f["origin"] == "declared" or before["flows"].get(f["id"]) == tuple(f["controls"]) or not f["source"].startswith("ext:"):
            continue
        kinds = [ctl[c]["kind"] for c in f["controls"] if c in ctl]
        f["authentication"] = auth_scheme([ctl[c]["name"] for c in f["controls"] if c in ctl and ctl[c]["kind"] in BLOCKING_KINDS]) if requires_auth(kinds) else "none"
    # the inferred authenticated caller exists only while some route it uses is guarded (synth._agents)
    if changed:
        drop = set()
        for t in ir["threat_agents"]:
            if t.get("origin") != "inferred" or t["access"] not in ("authenticated", "anonymous"):
                continue
            served = [eps[x] for x in eps if any(f["source"] in t["entry"] and f["target"] == eps[x]["process"] for f in ir["flows"])]
            main = [e for e in served if not e.get("infrastructure")]
            g = [e for e in main if guarded(e)]
            if t["access"] == "authenticated" and not g:
                drop.add(t["id"])
            elif t["access"] == "anonymous":
                t["rationale"] = f"{len(main)} entry points are reachable from outside, {len(main) - len(g)} of them without a detected authentication control"
        if drop:
            ir["threat_agents"] = [t for t in ir["threat_agents"] if t["id"] not in drop]
            if "assessments" in ir:
                ir["assessments"] = [a for a in ir["assessments"] if a["agent"] not in drop]


def _is_question(g):
    d = g["detail"]
    return g["kind"] == "unknown_attribute" and (d.startswith("Question: what is the ") and " of the link to " in d or d.startswith("Question: is ") and " encrypted at rest?" in d)


def _questions(ir):
    """The link and encryption-at-rest questions for the model as it now is (synth._gaps), in the place
    the old ones held: answered ones disappear, renamed elements are asked about by their new name,
    suppressed ones are not asked about."""
    stores = {s["id"]: s for s in ir["stores"]}
    ents = {e["id"]: e for e in ir["entities"]}
    fresh, asked = [], set()
    for fl in sorted(ir["flows"], key=lambda f: f["id"]):
        if fl["protocol"] == "in_process" or not (fl["authentication"] == "unknown" or fl["encryption"] == "unknown"):
            continue
        tgt = stores.get(fl["target"]) or ents.get(fl["target"]) or stores.get(fl["source"])
        if tgt is None or tgt["id"] in asked:
            continue
        asked.add(tgt["id"])
        unknowns = " and ".join(k for k in ("authentication", "encryption") if fl[k] == "unknown")
        fresh.append(OrderedDict(kind="unknown_attribute", path=fl["evidence"][0]["path"], line=fl["evidence"][0]["start_line"], detail=f"Question: what is the {unknowns} of the link to {tgt['name']}?"))
    for st in sorted(stores.values(), key=lambda s: s["id"]):
        if st["encryption_at_rest"] == "unknown" and any(c in SENSITIVE_CLASSES for c in st["data_classes"]):
            fresh.append(OrderedDict(kind="unknown_attribute", path=st["evidence"][0]["path"], line=st["evidence"][0]["start_line"], detail=f"Question: is {st['name']} encrypted at rest? It holds {', '.join(st['data_classes'])}."))
    out, placed = [], False
    for g in ir["gaps"]:
        if _is_question(g):
            if not placed:
                out += fresh; placed = True
            continue
        out.append(g)
    return out if placed else out + fresh


def _remove(ir, gone):
    """Remove elements and every reference to them, then anything left without a reason to exist."""
    procs = {p["id"]: p for p in ir["processes"]}
    changed = True
    while changed:                       # children of a suppressed process go with it
        changed = False
        for p in procs.values():
            if p["id"] not in gone and p.get("parent") in gone:
                gone.add(p["id"]); changed = True
    for k in COLLECTIONS:
        ir[k] = [n for n in ir[k] if n["id"] not in gone]
    ir["flows"] = [f for f in ir["flows"] if f["source"] not in gone and f["target"] not in gone]
    ir["entry_points"] = [e for e in ir["entry_points"] if e["process"] not in gone]
    live_eps = {e["id"] for e in ir["entry_points"]}
    for f in ir["flows"]:
        f["controls"] = [c for c in f["controls"] if c not in gone]
        f["crosses_boundary"] = [b for b in f["crosses_boundary"] if b not in gone]
        for pk in ("payload", "response_payload"):
            if (f.get(pk) or {}).get("schema_ref") in gone:
                del f[pk]["schema_ref"]
    for e in ir["entry_points"]:
        e["controls"] = [c for c in e["controls"] if c not in gone]
        e["reaches"] = [x for x in e.get("reaches", []) if x not in gone]
        e["call_chain"] = [x for x in e.get("call_chain", []) if x not in gone]
    for b in ir["boundaries"]:
        b["contains"] = [x for x in b["contains"] if x not in gone]
    ir["boundaries"] = [b for b in ir["boundaries"] if b["contains"]]
    live_b = {b["id"] for b in ir["boundaries"]}
    for f in ir["flows"]:
        f["crosses_boundary"] = [b for b in f["crosses_boundary"] if b in live_b]
    for a in ir["assets"]:
        a["held_by"] = [x for x in a["held_by"] if x not in gone]
        a["processed_by"] = [x for x in a["processed_by"] if x not in gone]
    ir["assets"] = [a for a in ir["assets"] if a["held_by"] or a["processed_by"]]
    for t in ir["threat_agents"]:
        t["entry"] = [x for x in t["entry"] if x not in gone]
        if t.get("location") and t["location"] not in live_b:
            del t["location"]
    ir["threat_agents"] = [t for t in ir["threat_agents"] if t["entry"]]
    for c in ir["controls"]:
        c["applies_to"] = [x for x in c["applies_to"] if x in live_eps]
    for w in ir["weaknesses"]:
        w["applies_to"] = [x for x in w["applies_to"] if x not in gone and (not x.startswith("ep:") or x in live_eps)]
    ir["weaknesses"] = [w for w in ir["weaknesses"] if w["applies_to"]]
    live_agents, live_assets = {t["id"] for t in ir["threat_agents"]}, {a["id"] for a in ir["assets"]}
    if "assessments" in ir:
        ir["assessments"] = [a for a in ir["assessments"] if a["agent"] in live_agents and a["asset"] in live_assets]
