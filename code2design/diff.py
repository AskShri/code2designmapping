"""Design delta between two IRs, matched by stable ID. Written for a pull-request comment: the
security-relevant changes first, each with the file and line that caused it."""
import json
import re
from collections import OrderedDict
from .model import BLOCKING_KINDS, SENSITIVE_CLASSES

COLLECTIONS = ("processes", "entities", "stores", "boundaries", "flows", "entry_points", "controls", "weaknesses", "schemas", "assets", "threat_agents")
VOLATILE = ("evidence", "confidence", "rationale")
# inverse indexes synthesis builds from other elements; their forward side (an entry point's controls,
# a process's flows) is already on the New/Removed lines, so a back-reference to an added or removed
# element is not a change of its own
DERIVED = {"controls": ("applies_to",), "boundaries": ("contains",), "assets": ("held_by", "processed_by"), "threat_agents": ("entry",)}


def _strip(n):
    return {k: v for k, v in n.items() if k not in VOLATILE}


def _core(k, n, churn):
    d = _strip(n)
    for f in DERIVED.get(k, ()):
        if isinstance(d.get(f), list):
            d[f] = sorted(x for x in d[f] if x not in churn)
    return d


def diff(base, head):
    """-> ({added, removed, changed, derived}, names). `derived` counts elements whose only difference
    is a back-reference to an added or removed element; they are not listed as changed."""
    out = {"added": [], "removed": [], "changed": [], "derived": 0}
    names = {}
    for ir in (base, head):
        for k in COLLECTIONS:
            for n in ir.get(k, []):
                names[n["id"]] = (k, n)
    churn = {n["id"] for k in COLLECTIONS for n in base.get(k, [])} ^ {n["id"] for k in COLLECTIONS for n in head.get(k, [])}
    for k in COLLECTIONS:
        b = {n["id"]: n for n in base.get(k, [])}
        h = {n["id"]: n for n in head.get(k, [])}
        for i in sorted(set(h) - set(b)):
            out["added"].append((k, h[i]))
        for i in sorted(set(b) - set(h)):
            out["removed"].append((k, b[i]))
        for i in sorted(set(b) & set(h)):
            cb, ch = _core(k, b[i], churn), _core(k, h[i], churn)
            if json.dumps(cb, sort_keys=True) != json.dumps(ch, sort_keys=True):
                keep = [f for f in DERIVED.get(k, ()) if f in cb or f in ch]
                out["changed"].append((k, {**b[i], **{f: cb[f] for f in keep if f in cb}}, {**h[i], **{f: ch[f] for f in keep if f in ch}}))
            elif json.dumps(_strip(b[i]), sort_keys=True) != json.dumps(_strip(h[i]), sort_keys=True):
                out["derived"] += 1
    return out, names


def _nm(i, names):
    if i not in names:
        return i
    n = names[i][1]
    if names[i][0] == "entry_points":
        return f"{n['method']} {n['path']}"
    return n.get("name") or i


def describe(k, n, names):
    nm = lambda i: _nm(i, names)  # noqa: E731
    if k == "flows":
        s = f"Flow: {nm(n['source'])} -> {nm(n['target'])} ({n['protocol']})"
        if n.get("payload"):
            s += f" carrying {', '.join(n['payload'].get('data_classes', []))}"
        if n.get("crosses_boundary"):
            s += f", crosses {len(n['crosses_boundary'])} boundary, controls: {', '.join(nm(c) for c in n['controls']) or 'none'}"
        return s + (" [inferred]" if n.get("origin") == "inferred" else "")
    if k == "entry_points":
        return f"Entry point: {n['method']} {n['path']} ({n.get('exposure', 'unknown')}), controls: {', '.join(nm(c) for c in n['controls']) or 'none'}"
    if k == "weaknesses":
        return f"Weakness ({n['severity']}, {n['cwe']}): {n['name']}"
    if k == "schemas":
        return f"Schema: {n['name']} ({len(n['fields'])} fields: {', '.join(sorted({f.get('data_class', 'unknown') for f in n['fields']}))})"
    singular = {"processes": "Process", "entities": "External entity", "stores": "Data store", "boundaries": "Boundary", "controls": "Control", "assets": "Asset", "threat_agents": "Threat agent"}
    return f"{singular.get(k, k)}: {n.get('name', n['id'])}"


def _list_delta(b, h, names):
    add = [x for x in h if x not in b]
    rem = [x for x in b if x not in h]
    return ", ".join([f"+{_nm(x, names)}" for x in add] + [f"-{_nm(x, names)}" for x in rem])


def describe_change(k, b, h, names):
    parts = []
    for f in sorted(set(b) | set(h)):
        if f in VOLATILE or f in ("identity", "id") or json.dumps(b.get(f), sort_keys=True) == json.dumps(h.get(f), sort_keys=True):
            continue
        bv, hv = b.get(f), h.get(f)
        if isinstance(bv, list) and isinstance(hv, list) and all(isinstance(x, str) for x in bv + hv):
            parts.append(f"{f} {_list_delta(bv, hv, names)}")
        elif f == "fields":
            bf, hf = {x["name"]: x for x in bv or []}, {x["name"]: x for x in hv or []}
            parts.append("fields " + ", ".join([f"+{x} ({hf[x].get('data_class', 'unknown')})" for x in sorted(set(hf) - set(bf))] + [f"-{x}" for x in sorted(set(bf) - set(hf))] +
                                                [f"{x}: {bf[x].get('data_class', 'unknown')} -> {hf[x].get('data_class', 'unknown')}" for x in sorted(set(bf) & set(hf)) if bf[x] != hf[x]]))
        elif isinstance(bv, (str, int, float, bool)) or isinstance(hv, (str, int, float, bool)) or bv is None or hv is None:
            parts.append(f"{f}: {bv} -> {hv}")
        else:
            parts.append(f"{f} changed")
    return "; ".join(parts)


def severity(k, n, names, change=None):
    """0 = security-relevant, 1 = attack surface or data, 2 = structure."""
    if k == "weaknesses":
        return 0 if n["severity"] in ("high", "medium") else 1
    if k == "flows" and n["target"].startswith("ext:") and any(c in SENSITIVE_CLASSES for c in (n.get("payload") or {}).get("data_classes", [])):
        return 0
    if k == "entry_points":
        ctl = [names[c][1]["kind"] for c in n["controls"] if c in names]
        if n.get("exposure") == "public" and not any(c in BLOCKING_KINDS for c in ctl):
            return 0
        if change and "controls" in change:
            return 0
        return 1
    if k in ("entities", "stores", "controls", "assets", "threat_agents", "boundaries"):
        return 1
    if k == "flows" and n.get("crosses_boundary"):
        return 1
    if k == "schemas" and change and "data_class" in change or k == "schemas" and any(f.get("data_class") in SENSITIVE_CLASSES for f in n.get("fields", [])):
        return 1
    return 2


def _ev(n):
    e = (n.get("evidence") or [{}])[0]
    return f"{e.get('path')}:{e.get('start_line')}" if e.get("path") else ""


def revisit_triggers(base, head):
    """Black Duck revisits a threat model when assets or controls, the attack surface, or the threat
    agents change. Pure set differences over the two models; each item names the element and its line."""
    def by_id(ir, k):
        return {n["id"]: n for n in ir.get(k, [])}
    t = OrderedDict([("assets_or_controls", []), ("attack_surface", []), ("threat_agents", [])])
    for k, label in (("assets", "asset"), ("controls", "control")):
        b, h = by_id(base, k), by_id(head, k)
        t["assets_or_controls"] += [f"+ {label} {h[i]['name']} ({_ev(h[i])})" for i in sorted(set(h) - set(b))]
        t["assets_or_controls"] += [f"- {label} {b[i]['name']}" for i in sorted(set(b) - set(h))]
    bs, hs = by_id(base, "stores"), by_id(head, "stores")
    for i in sorted(set(bs) & set(hs)):
        if bs[i]["data_classes"] != hs[i]["data_classes"]:
            t["assets_or_controls"].append(f"~ data classes of {hs[i]['name']}: {', '.join(bs[i]['data_classes']) or '-'} -> {', '.join(hs[i]['data_classes']) or '-'}")
    be, he = by_id(base, "entry_points"), by_id(head, "entry_points")
    label = lambda e: f"{e['method']} {e['path']}"  # noqa: E731
    for i in sorted(set(be) & set(he)):
        if be[i]["controls"] != he[i]["controls"]:
            t["assets_or_controls"].append(f"~ controls of {label(he[i])} ({_ev(he[i])})")
    for i in sorted(set(he) - set(be)):
        t["attack_surface"].append(f"+ entry point {label(he[i])} ({he[i].get('exposure', 'unknown')}, {_ev(he[i])})")
    for i in sorted(set(be) - set(he)):
        t["attack_surface"].append(f"- entry point {label(be[i])}")
    for i in sorted(set(be) & set(he)):
        if be[i].get("exposure") != he[i].get("exposure"):
            t["attack_surface"].append(f"~ exposure of {label(he[i])}: {be[i].get('exposure')} -> {he[i].get('exposure')}")
    bx, hx = by_id(base, "entities"), by_id(head, "entities")
    t["attack_surface"] += [f"+ external entity {hx[i]['name']} ({_ev(hx[i])})" for i in sorted(set(hx) - set(bx))]
    bf, hf = by_id(base, "flows"), by_id(head, "flows")
    for i in sorted(set(hf)):
        if hf[i].get("crosses_boundary") and (i not in bf or bf[i].get("crosses_boundary") != hf[i]["crosses_boundary"]):
            t["attack_surface"].append(f"~ boundary crossing on flow {i} ({_ev(hf[i])})")
    ba, ha = by_id(base, "threat_agents"), by_id(head, "threat_agents")
    t["threat_agents"] += [f"+ threat agent {ha[i]['name']}" for i in sorted(set(ha) - set(ba))]
    t["threat_agents"] += [f"- threat agent {ba[i]['name']}" for i in sorted(set(ba) - set(ha))]
    for i in sorted(set(ba) & set(ha)):
        if any(ba[i].get(f) != ha[i].get(f) for f in ("entry", "access", "passes_controls", "canonical_class")):
            t["threat_agents"].append(f"~ threat agent {ha[i]['name']}")
    for a in head.get("assessments", []):
        if a.get("stale"):
            t["assets_or_controls"].append(f"! team assessment of {a['agent']} x {a['asset']} is stale: the path it judged has changed")
    return t


def control_path_changes(base, head):
    """Traceability rows whose status got worse or better, or whose weakest path changed."""
    from . import trace
    b = {r["row_id"]: r for r in trace.matrix_rows(base)}
    h = {r["row_id"]: r for r in trace.matrix_rows(head)}
    rank = trace.STATUS_RANK
    worse, better, moved = [], [], []
    for rid in sorted(set(b) | set(h)):
        rb, rh = b.get(rid), h.get(rid)
        if rh is None or rb is None:
            continue
        if rank[rh["control_status"]] < rank[rb["control_status"]]:
            worse.append((rb, rh))
        elif rank[rh["control_status"]] > rank[rb["control_status"]]:
            better.append((rb, rh))
        elif rb["path_fingerprint"] != rh["path_fingerprint"]:
            moved.append((rb, rh))
    return worse, better, moved


def revisit_section(base, head):
    t = revisit_triggers(base, head)
    titles = {"assets_or_controls": "Assets or controls changed", "attack_surface": "Attack surface changed", "threat_agents": "Threat agents changed"}
    out = ["### Threat model revisit", ""]
    for k, items in t.items():
        out.append(f"- **{titles[k]}: {'yes' if items else 'no'}**")
        for x in items[:12]:
            out.append(f"  - {x}")
        if len(items) > 12:
            out.append(f"  - ... {len(items) - 12} more")
    fired = any(t.values())
    if not fired:
        out.append("")
        out.append("No threat-model revisit trigger.")
    names = {n["id"]: n.get("name", n["id"]) for ir in (base, head) for k in ("threat_agents", "assets") for n in ir.get(k, [])}
    worse, better, moved = control_path_changes(base, head)
    if worse or better or moved:
        out += ["", "### Control-path changes", ""]
        for title_, lst in (("Worsened", worse), ("Improved", better), ("Path changed, same status", moved)):
            for rb, rh in lst[:15]:
                out.append(f"- {title_}: {names.get(rh['agent_id'], rh['agent_id'])} x {names.get(rh['asset_id'], rh['asset_id'])}: {rb['control_status']} -> {rh['control_status']}")
    q = questions(base, head)
    if q:
        out += ["", "### Questions for the threat model", ""] + q
    return out, fired


WRITE_METHODS = ("POST", "PUT", "PATCH", "DELETE")
MAX_QUESTIONS = 12
QUESTION_ORDER = ("weakness", "control", "entry", "external", "crossing", "store", "asset", "validation", "exposure", "reach")
FIRM_REACH_GAPS = ("handler_not_found", "unfollowed_call", "unrecognised_access", "unnamed_table")


def questions(base, head):
    """The questions a change puts to the threat model, most pressing first. Each is tied to one changed
    element and its line, and tagged with the part of the model it belongs to (attack surface, controls,
    assets): the three things whose change makes Black Duck revisit a threat model. Derived only from the
    two models, so the same change always asks the same questions."""
    def by_id(ir, k):
        return {n["id"]: n for n in ir.get(k, [])}
    names = {n["id"]: n.get("name", n["id"]) for ir in (base, head) for k in ("processes", "stores", "entities", "boundaries") for n in ir.get(k, [])}
    hctl, bctl = by_id(head, "controls"), by_id(base, "controls")
    hst = by_id(head, "stores")
    be, he = by_id(base, "entry_points"), by_id(head, "entry_points")
    label = lambda e: f"`{e['method']} {e['path']}`"  # noqa: E731
    at = lambda n: f" ({_ev(n)})" if _ev(n) else ""  # noqa: E731
    out = []       # (rank, order key, text)

    def kinds(e, ctl):
        return {ctl[c]["kind"] for c in e.get("controls", []) if c in ctl and not ctl[c].get("conditional")}

    def reached(e):
        ids = [t for t in e.get("reaches", []) if t in hst]
        sens = [t for t in ids if set(hst[t].get("data_classes", [])) & set(SENSITIVE_CLASSES)]
        return ids, sens

    def route_key(e):
        return f"{e['path']} {e['method']}"

    def listing(es, cap=4):
        """Routes of a grouped question: those reaching sensitive stores first, then by path and method."""
        es = sorted(es, key=lambda e: (not reached(e)[1], e["path"], e["method"]))
        return ", ".join(label(e) for e in es[:cap]) + (f" and {len(es) - cap} more" if len(es) > cap else "")

    unvalidated = []
    open_eps = {}           # rank -> new entry points callable without authentication (grouped per rank)
    infra_open = {}         # (rank, provided_by) -> new infrastructure routes reachable without authentication
    for i in sorted(set(he) - set(be), key=lambda i: route_key(he[i])):
        e, k = he[i], kinds(he[i], hctl)
        ids, sens = reached(e)
        reach = (" It reaches " + ", ".join(names[t] for t in (sens or ids)[:4]) + ("." if len(sens or ids) <= 4 else " and more.")) if ids else ""
        if e.get("infrastructure"):
            # public: asked; unknown exposure: asked one rank lower, only for routes a library provides (docs,
            # debug pages), so plain health probes do not fill the list
            if not k & set(BLOCKING_KINDS) and (e.get("exposure") == "public" or (e.get("exposure") != "internal" and e.get("provided_by"))):
                infra_open.setdefault((2 if e.get("exposure") == "public" else 3, e.get("provided_by") or ""), []).append(e)
            continue
        # unknown exposure (no deployment descriptor places the route) is not internal: still ask, one rank lower
        if e.get("exposure") != "internal" and not k & set(BLOCKING_KINDS):
            hook = re.search(r"webhook|callback|/hooks?(/|$)", e["path"], re.I) and "signing" not in k
            public = e.get("exposure") == "public"
            if hook:
                note = "" if public else " Its exposure is unknown: no deployment descriptor shows whether it is reachable from outside."
                out.append((0 if public else 1, "entry", route_key(e), f"[attack surface] New entry point {label(e)} can be called without authentication{at(e)}.{note}{reach} "
                                                                       "No signature check was found: how is the sender verified?"))
            else:
                open_eps.setdefault(0 if public else 1, []).append((e, reach))
        elif "authn" in k and "authz" not in k and (sens or e["method"] in WRITE_METHODS):
            out.append((1, "entry", route_key(e), f"[controls] New entry point {label(e)} requires a login but no authorization check was found{at(e)}.{reach} Can a signed-in user act on another user's data?"))
        if e["method"] in ("POST", "PUT", "PATCH") and ids and "input_validation" not in k:
            unvalidated.append(label(e))
    ask = "Is that intended, and what limits what an anonymous caller can do?"
    for rank, lst in sorted(open_eps.items()):
        note = "" if rank == 0 else " Its exposure is unknown: no deployment descriptor shows whether it is reachable from outside."
        if len(lst) == 1:
            e, reach = lst[0]
            out.append((rank, "entry", route_key(e), f"[attack surface] New entry point {label(e)} can be called without authentication{at(e)}.{note}{reach} {ask}"))
            continue
        es = [e for e, _r in lst]
        sens = sorted({names[t] for e in es for t in reached(e)[1]})
        reach = (" Among them, some reach " + ", ".join(sens[:4]) + (" and more" if len(sens) > 4 else "") + ".") if sens else ""
        note = note.replace("Its exposure is", "Their exposure is").replace("whether it is", "whether they are")
        out.append((rank, "entry", route_key(min(es, key=route_key)), f"[attack surface] {len(es)} new entry points can be called without authentication: {listing(es)}.{note}{reach} {ask}"))
    for (rank, prov), es in sorted(infra_open.items()):
        by = f", provided by {prov}," if prov else ""
        when = " It is registered only in some environments." if all(e.get("conditional") for e in es) else \
            " Some are registered only in some environments." if any(e.get("conditional") for e in es) else ""
        if len(es) == 1:
            e = es[0]
            state = "is public" if rank == 2 else "can be reached without authentication; its exposure is unknown"
            out.append((rank, "entry", route_key(e), f"[attack surface] {label(e)}{by} {state}{at(e)}.{when} Should it be reachable in production?"))
        else:
            state = "are public" if rank == 2 else "can be reached without authentication; their exposure is unknown"
            when = when.replace("It is", "They are")
            out.append((rank, "entry", route_key(min(es, key=route_key)), f"[attack surface] {listing(es)}{by} {state}.{when} Should they be reachable in production?"))
    if unvalidated:
        more = f" and {len(unvalidated) - 5} more" if len(unvalidated) > 5 else ""
        out.append((2, "validation", "~validation", f"[controls] No input validation was found on {', '.join(unvalidated[:5])}{more}. What checks the request before it is stored?"))
    now_known, published = [], {}
    for i in sorted(set(be) & set(he), key=lambda i: route_key(he[i])):
        lost = sorted((bctl[c]["kind"], bctl[c]["name"]) for c in be[i].get("controls", []) if c in bctl and c not in he[i].get("controls", [])
                      and bctl[c]["kind"] not in kinds(he[i], hctl))
        for kind, name in lost:
            out.append((0 if kind in BLOCKING_KINDS else 1, "control", route_key(he[i]) + " " + kind, f"[controls] {label(he[i])} no longer has {name} ({kind.replace('_', ' ')}){at(he[i])}. What protects it now?"))
        was = be[i].get("exposure")
        if was != he[i].get("exposure") and he[i].get("exposure") == "public":
            if was in (None, "unknown"):     # the model learned the exposure (e.g. a descriptor was added): a refinement, asked once
                now_known.append(he[i])
            else:
                published.setdefault(was, []).append(he[i])
    for was, es in sorted(published.items()):     # internal -> public: one question per former exposure
        if len(es) == 1:
            out.append((0, "exposure", route_key(es[0]) + "~exp", f"[attack surface] {label(es[0])} is now public (was {was}){at(es[0])}. Are its controls enough for callers from outside?"))
        else:
            out.append((0, "exposure", route_key(min(es, key=route_key)) + "~exp",
                        f"[attack surface] {len(es)} routes are now public (were {was}): {listing(es)}. Are their controls enough for callers from outside?"))
    if now_known:
        shown = ", ".join(label(e) for e in now_known[:4]) + (" and more" if len(now_known) > 4 else "")
        n = len(now_known)
        out.append((2, "exposure", "~exp-known", f"[attack surface] Exposure is now known: {n} {'route is' if n == 1 else 'routes are'} public ({shown}), previously unknown. "
                                                 f"Are {'its' if n == 1 else 'their'} controls enough for callers from outside?"))
    bx, hx = by_id(base, "entities"), by_id(head, "entities")
    bf, hf = by_id(base, "flows"), by_id(head, "flows")
    bb = by_id(base, "boundaries")
    new_ext = {i for i in set(hx) - set(bx) if hx[i]["identity"][-1] == "outbound"}
    for i in sorted(new_ext):
        fl = [f for f in hf.values() if f["target"] == i]
        classes = sorted({c for f in fl for c in (f.get("payload") or {}).get("data_classes", [])})
        enc = sorted({f.get("encryption", "unknown") for f in fl})
        sent = f" It receives {', '.join(classes)} data." if classes else ""
        chan = f" Encryption in transit: {', '.join(enc)}." if fl else ""
        out.append((0 if set(classes) & set(SENSITIVE_CLASSES) and enc != ["tls"] else 1, "external", i,
                    f"[attack surface] New external system **{hx[i]['name']}**{at(hx[i])}.{sent}{chan} Which credential is used, and what happens if it is unavailable or answers with hostile data?"))
    inbound = {i for i, x in hx.items() if x["identity"][-1] == "inbound"}
    crossing = {}
    for i in sorted(hf):
        f = hf[i]
        # the caller's side of a new entry point and a new external system are asked about above
        if f.get("crosses_boundary") and f["target"] not in new_ext and f["source"] not in inbound and (i not in bf or not bf[i].get("crosses_boundary")) and f.get("protocol") != "in_process":
            if f["source"] in hx or f["target"] in hx:
                crossing.setdefault(("ext", f["source"]), []).append(f)
            else:   # between the app's own processes and stores: one question per set of boundaries crossed
                crossing.setdefault(("own", tuple(sorted(f["crosses_boundary"]))), []).append(f)
    for (scope, grp), fl in sorted(crossing.items()):
        classes = sorted({c for f in fl for c in (f.get("payload") or {}).get("data_classes", [])})
        enc = sorted({f.get("encryption", "unknown") for f in fl})
        auth = sorted({f.get("authentication", "unknown") for f in fl})
        bnd = ", ".join(sorted({names.get(b, b) for f in fl for b in f["crosses_boundary"]}))
        what = (", ".join(classes) + " data") if classes else "Data"
        tail = f"Encryption in transit: {', '.join(enc)}; authentication: {', '.join(auth)}. Is that enough for this boundary?"
        if scope == "ext":
            dsts = list(dict.fromkeys(names.get(f["target"], f["target"]) for f in fl))
            to = ", ".join(dsts[:4]) + (f" and {len(dsts) - 4} more" if len(dsts) > 4 else "")
            out.append((0 if set(classes) & set(SENSITIVE_CLASSES) and enc != ["tls"] else 1, "crossing", fl[0]["id"],
                        f"[attack surface] {what} now flows from {names.get(grp, grp)} to {to} across a trust boundary ({bnd}){at(fl[0])}. {tail}"))
            continue
        # inside the deployment: below the authn/authz questions, and lower still when the boundaries already existed
        rank = 2 if all(b in bb for b in grp) else 1
        if len(fl) == 1:
            f = fl[0]
            text = f"{what} now flows from {names.get(f['source'], f['source'])} to {names.get(f['target'], f['target'])} across a trust boundary ({bnd}){at(f)}."
        else:
            pairs = [f"{names.get(f['source'], f['source'])} to {names.get(f['target'], f['target'])}" for f in fl]
            text = (f"{what} now flows across a trust boundary ({bnd}) in {len(fl)} new flows between the app's own processes and data stores: "
                    + "; ".join(pairs[:4]) + (f" and {len(pairs) - 4} more" if len(pairs) > 4 else "") + ".")
        out.append((rank, "crossing", fl[0]["id"], f"[attack surface] {text} {tail}"))
    bs = by_id(base, "stores")
    for i in sorted(set(hst) - set(bs)):
        st = hst[i]
        holds = f" holding {', '.join(st['data_classes'])} data" if st.get("data_classes") else ""
        out.append((1, "store", i, f"[assets] New data store **{st['name']}**{holds}{at(st)}. Who can reach it directly, and is it encrypted at rest (currently {st.get('encryption_at_rest', 'unknown')})?"))
    for line in asset_questions(base, head, cap=None):
        out.append((1, "asset", "~asset" + line, "[assets] " + line[2:]))
    bw = {w["id"] for w in base.get("weaknesses", [])}
    for w in sorted(head.get("weaknesses", []), key=lambda w: w["id"]):
        if w["id"] not in bw and w.get("severity") in ("high", "medium"):
            out.append((0 if w["severity"] == "high" else 1, "weakness", w["id"], f"[controls] New weakness: {w['name']}{at(w)}. Is it accepted, or should it be fixed before this merges?"))
    # entry points whose path the tool could not follow, where that is new in this change: what they reach may be
    # incomplete, so the questions above may miss something there
    gapped = []
    for i, e in sorted(he.items(), key=lambda kv: route_key(kv[1])):
        if e.get("infrastructure"):
            continue
        before = {(g["path"], g["line"]) for g in be.get(i, {}).get("reach_gaps", []) if g.get("kind") in FIRM_REACH_GAPS}
        new_gaps = [g for g in e.get("reach_gaps", []) if g.get("kind") in FIRM_REACH_GAPS and (g["path"], g["line"]) not in before]
        if new_gaps:
            gapped.append((e, new_gaps[0]))
    if gapped:
        es = [e for e, _g in gapped]
        g = gapped[0][1]
        where = f"{g['path']}:{g['line']}" + (f" ({g['call']})" if g.get("call") else "")
        out.append((2, "reach", route_key(es[0]),
                    f"[model] The tool could not follow the path of {listing(es)} to the end, for example at {where}: {g['reason']}. "
                    + ("What it reads, writes or calls" if len(es) == 1 else "What they read, write or call") + " there is missing above. Check it by hand, or add an override."))
    # route-like code that produced no entry point, or paths that may lack a prefix, new in this change
    bseen = {(g.get("path"), g.get("detail")) for g in base.get("gaps", []) if g.get("kind") == "unrecognised_route"}
    unseen = [g for g in head.get("gaps", []) if g.get("kind") == "unrecognised_route" and (g.get("path"), g.get("detail")) not in bseen]
    newly_pathless = [e for i, e in sorted(he.items(), key=lambda kv: route_key(kv[1])) if e.get("path_gap") and not be.get(i, {}).get("path_gap")]
    if unseen:
        g = unseen[0]
        more = f" (and {len(unseen) - 1} more place{'s' if len(unseen) > 2 else ''})" if len(unseen) > 1 else ""
        out.append((2, "reach", "~routes", f"[attack surface] Routes may be missing from this model: at {g['path']}:{g.get('line', '')}{more}, {g['detail'][0].lower() + g['detail'][1:]} "
                                           "Their controls and what they reach are missing too. Check them by hand, or add an override."))
    if newly_pathless:
        out.append((2, "reach", "~paths", f"[attack surface] The paths of {listing(newly_pathless)} may lack a prefix: {newly_pathless[0]['path_gap']}."))
    # within a rank: new weaknesses and lost controls first, then new attack surface, then changes of the model's knowledge
    out.sort(key=lambda x: (x[0], QUESTION_ORDER.index(x[1]), x[2]))
    shown = out[:MAX_QUESTIONS]
    if len(out) > MAX_QUESTIONS:
        # every kind of question present at the top rank gets a slot before the rest are filled in order
        first = []
        for cat in QUESTION_ORDER:
            hit = next((q for q in out if q[0] == out[0][0] and q[1] == cat), None)
            if hit is not None:
                first.append(hit)
        keep = set(map(id, first[:MAX_QUESTIONS]))
        for q in out:
            if len(keep) >= MAX_QUESTIONS:
                break
            keep.add(id(q))
        shown = [q for q in out if id(q) in keep]
    lines = [f"{n}. {t}" for n, (_r, _c, _k, t) in enumerate(shown, 1)]
    if len(out) > MAX_QUESTIONS:
        rest = [q for q in out if q not in shown]
        lower = min(q[0] for q in rest) > max(q[0] for q in shown)
        lines.append(f"\n{len(out) - MAX_QUESTIONS} more questions{' of lower priority' if lower else ''} are not listed.")
    return lines


def asset_questions(base, head, cap=10):
    """For new assets and stores newly holding sensitive data: the questions Black Duck asks of an asset."""
    from .model import SENSITIVE_CLASSES
    out = []
    bs = {s["id"]: s for s in base.get("stores", [])}
    names = {n["id"]: n.get("name", n["id"]) for k in ("processes", "stores", "entities") for n in head.get(k, [])}
    for a in sorted(head.get("assets", []), key=lambda a: a["id"]):
        if a["id"] not in {x["id"] for x in base.get("assets", [])}:
            out.append(f"- New asset **{a['name']}**: held by {', '.join(names.get(x, x) for x in a['held_by']) or 'nothing modelled'}; who may read or change it, and how is that enforced?")
    for st in sorted(head.get("stores", []), key=lambda s: s["id"]):
        if st["id"] not in bs:
            continue        # a new store is asked about as a new data store, with its data classes
        new = set(st["data_classes"]) - set(bs[st["id"]].get("data_classes", []))
        if new & set(SENSITIVE_CLASSES):
            out.append(f"- **{st['name']}** now holds {', '.join(sorted(new))}: is it encrypted at rest (currently {st['encryption_at_rest']}), and who can reach it directly?")
    if cap is None or len(out) <= cap:
        return out
    return out[:cap] + [f"- ... {len(out) - cap} more"]


def markdown(base, head, title="Design delta"):
    d, names = diff(base, head)
    out = [f"## {title}", ""]
    rev, _fired = revisit_section(base, head)
    out += rev + [""]
    for section, label, sign in (("added", "New", "+"), ("removed", "Removed", "-")):
        items = sorted(d[section], key=lambda kn: (severity(kn[0], kn[1], names), kn[0], kn[1]["id"]))
        out += [f"### {label} ({len(items)})", ""]
        for k, n in items[:60]:
            ev = n["evidence"][0] if n.get("evidence") else {}
            mark = "**" if severity(k, n, names) == 0 else ""
            out.append(f"- {sign} {mark}{describe(k, n, names)}{mark}" + (f"  ({ev.get('path')}:{ev.get('start_line')})" if ev else ""))
        if len(items) > 60:
            out.append(f"- ... {len(items) - 60} more")
        out.append("")
    changed = sorted(((severity(k, h, names, describe_change(k, b, h, names)), k, b, h) for k, b, h in d["changed"]), key=lambda x: (x[0], x[1], x[3]["id"]))
    out += [f"### Changed ({len(changed)})", ""]
    for sev, k, b, h in changed[:60]:
        ev = h["evidence"][0] if h.get("evidence") else {}
        mark = "**" if sev == 0 else ""
        out.append(f"- ~ {mark}{describe(k, h, names)}{mark}: {describe_change(k, b, h, names)}" + (f"  ({ev.get('path')}:{ev.get('start_line')})" if ev else ""))
    if len(changed) > 60:
        out.append(f"- ... {len(changed) - 60} more")
    if d["derived"]:
        out.append(f"- {d['derived']} back-reference updates (control coverage, boundary membership, asset holders, agent entry) follow from the New and Removed items above and are not listed")
    out.append("")
    touched = {n["id"] for _k, n in d["removed"]} | {b["id"] for _k, b, _h in d["changed"]}
    same = sum(1 for k in ("processes", "entities", "stores", "flows") for n in base.get(k, []) if n["id"] not in touched)
    out.append(f"Unchanged: {same} elements and flows.")
    return "\n".join(out) + "\n"
