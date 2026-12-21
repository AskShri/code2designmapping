"""Renderers. Every output reads only the IR, so a model edited by overrides renders the same way.

  dfd()        Mermaid flowchart DFDs at L0, L1 and L2 (node and edge budgets, Gane-Sarson-like shapes)
  sequence()   one control-flow sequence diagram per entry point: caller, controls in registration
               order, handler, the modules it calls, and what it reaches
  stride()     STRIDE-per-element table with weaknesses (CWE, severity) first
  matrix()     Black Duck style control-path traceability matrix (threat agent x asset)
  report()     coverage, attack surface, lint, inferred elements and open questions
"""
import re
from collections import Counter, OrderedDict
from . import trace
from .model import BLOCKING_KINDS, SENSITIVE_CLASSES, SEVERITY_ORDER, WEAKNESSES, requires_auth, sid

NODE_BUDGET = 25
EDGE_BUDGET = 40
MAX_FLOW_DIAGRAMS = 40          # sequence diagrams written per run; the report lists the entry points left out
LABEL_MAX = 60
STRIDE_LETTERS = {"S": "Spoofing", "T": "Tampering", "R": "Repudiation", "I": "Information disclosure", "D": "Denial of service", "E": "Elevation of privilege"}
STRIDE_BY_TYPE = {"ext": "S R", "proc": "S T R I D E", "store": "T R I D", "flow": "T I D"}


def _mm(x):
    return x.replace(":", "_")


def _short(s, n=LABEL_MAX):
    s = " ".join(str(s).split())
    return s if len(s) <= n else s[:n - 3].rstrip() + "..."


def _label(s, n=LABEL_MAX):
    """Text safe inside a quoted Mermaid flowchart label."""
    return _short(str(s).replace('"', "'").replace("[", "(").replace("]", ")").replace(";", ",").replace("#", "").replace("%%", "").replace("|", "/")
                  .replace("<", "\u2039").replace(">", "\u203a"), n)     # <id> must not be read as HTML


def _seq_text(s, n=LABEL_MAX):
    """Text safe inside a sequenceDiagram participant alias or message."""
    return _short(str(s).replace(";", ",").replace(":", " -").replace("#", "").replace("%%", "").replace("-->", "to").replace("->", "to")
                  .replace("<", "\u2039").replace(">", "\u203a"), n)


def cell(s):
    """Text safe inside a Markdown table cell."""
    return " ".join(str(s).split()).replace("\\", "\\\\").replace("|", "\\|")


class View:
    def __init__(self, ir):
        self.ir = ir
        self.procs = {p["id"]: p for p in ir["processes"]}
        self.nodes = {**self.procs, **{e["id"]: e for e in ir["entities"]}, **{s["id"]: s for s in ir["stores"]}}
        self.stores = {s["id"] for s in ir["stores"]}
        self.ents = {e["id"] for e in ir["entities"]}
        self.inbound = {e["id"] for e in ir["entities"] if (e.get("direction") or (e.get("identity") or [""])[-1]) == "inbound"}
        self.sch = {s["id"]: s for s in ir["schemas"]}
        self.ctl = {c["id"]: c for c in ir["controls"]}
        self.eps = {e["id"]: e for e in ir["entry_points"]}
        self.bnames = {b["id"]: str(b["name"]) for b in ir["boundaries"]}
        self.infra_procs = {e["process"] for e in ir["entry_points"] if e.get("infrastructure")} - {e["process"] for e in ir["entry_points"] if not e.get("infrastructure")}
        self.children = {}
        for p in self.procs.values():
            if p.get("parent"):
                self.children.setdefault(p["parent"], []).append(p["id"])
        self.display = self._unique_display()
        self.out_of_scope = set(ir["provenance"].get("scope", {}).get("out_of_scope_elements", []))
        # an out-of-scope entry point takes its handler out of scope with it
        self.oos_nodes = self.out_of_scope | {self.eps[x]["process"] for x in self.out_of_scope if x in self.eps}
        self.groups = {}                  # synthetic node id -> (label, member ids), made by the node budget

    def name(self, nid):
        if nid in self.display:
            return self.display[nid]
        n = self.nodes.get(nid) or self.ctl.get(nid) or self.eps.get(nid)
        return (n.get("name") or nid) if n else nid

    def _unique_display(self):
        """Labels are truncated for diagrams; two elements must never render the same label."""
        out, seen = {}, Counter()
        for nid in sorted(self.nodes):
            out[nid] = _label(self.nodes[nid].get("name") or nid)
            seen[out[nid]] += 1
        for nid in sorted(self.nodes):
            if seen[out[nid]] > 1:
                out[nid] = _label(self.nodes[nid].get("name") or nid, LABEL_MAX - 7) + f" ({nid.split(':')[1][:4]})"
        return out

    def ancestor_at(self, pid, level):
        p = self.procs[pid]
        while p["level"] > level and p.get("parent"):
            p = self.procs[p["parent"]]
        return p["id"]

    def mm_node(self, nid, label=None):
        lab = _label(label) if label else self.display[nid]
        oos = ":::oos" if nid in self.oos_nodes else ""
        if nid.startswith("proc"):
            return f'{_mm(nid)}(["{lab}"]){oos}'
        if nid.startswith("store"):
            return f'{_mm(nid)}[("{lab}")]{oos}'
        return f'{_mm(nid)}["{lab}"]{oos}'

    def edge_label(self, f, n=LABEL_MAX):
        p = f.get("payload") or {}
        name = p.get("name") or (self.sch[p["schema_ref"]]["name"] if p.get("schema_ref") in self.sch else "")
        dc = ",".join(c for c in p.get("data_classes", []) if c not in ("internal", "public"))
        proto = "call" if f["protocol"] == "in_process" else f["protocol"]
        return _label(f"{proto}: {name}".rstrip(": ") + (f" ({dc})" if dc else ""), n)

    @staticmethod
    def link_tag(fs):
        """Per-hop transport and authentication on a boundary-crossing edge; rolled-up edges show the
        weakest value, '?' where code cannot tell."""
        crossing = [f for f in fs if f["crosses_boundary"] and f["protocol"] != "in_process"]
        if not crossing:
            return ""
        enc = min((f["encryption"] for f in crossing), key=lambda v: {"none": 0, "unknown": 1}.get(v, 2))
        auth = min((f["authentication"] for f in crossing), key=lambda v: {"none": 0, "unknown": 1}.get(v, 2))
        return f"⟨{ {'tls': 'TLS', 'none': 'plaintext'}.get(enc, 'TLS?') } auth:{ {'unknown': '?'}.get(auth, auth) }⟩ "

    # ================================================================ DFD
    def _rollup(self, level, focus=None):
        rolled = OrderedDict()

        def in_focus(x):
            return x.startswith("proc") and self.ancestor_at(x, 1) == focus
        for f in self.ir["flows"]:
            if f["source"] in self.infra_procs or f["target"] in self.infra_procs:
                continue
            s = self.ancestor_at(f["source"], level) if f["source"] in self.procs else f["source"]
            t = self.ancestor_at(f["target"], level) if f["target"] in self.procs else f["target"]
            if focus:
                if not (in_focus(s) or in_focus(t)):
                    continue
                if s in self.procs and not in_focus(s):
                    s = self.ancestor_at(s, 1)
                if t in self.procs and not in_focus(t):
                    t = self.ancestor_at(t, 1)
            if s != t:
                rolled.setdefault((s, t), []).append(f)
        shown = {s for s, _ in rolled} | {t for _, t in rolled}
        if focus and not any(in_focus(x) for x in shown):
            shown.add(focus)
        return rolled, shown

    def _budget(self, rolled, shown, extra=0):
        summaries = Counter()
        if len(shown) + extra > NODE_BUDGET:          # collapse the least-connected entities, then stores
            deg = Counter()
            for s, t in rolled:
                deg[s] += 1; deg[t] += 1
            for group, summary in ((self.ents - self.inbound, "ext:summary"), (self.stores, "store:summary")):
                members = sorted((x for x in shown if x in group), key=lambda x: (deg[x], x))
                while len(shown) + extra > NODE_BUDGET and len(members) > 3:
                    victim = members.pop(0)
                    for key in [k for k in rolled if victim in k]:
                        fs = rolled.pop(key)
                        rolled.setdefault(tuple(summary if k == victim else k for k in key), []).extend(fs)
                    shown.discard(victim); shown.add(summary); summaries[summary] += 1
        if len(shown) + extra > NODE_BUDGET:
            self._group_processes(rolled, shown, NODE_BUDGET - extra)
        return summaries

    def _group_key_fns(self):
        eps_of = {}
        for e in self.ir["entry_points"]:
            eps_of.setdefault(e["process"], []).append(e)

        def segment(pid):
            eps = sorted(eps_of.get(pid, []), key=lambda e: e["id"])
            if not eps:
                return None
            seg = [x for x in eps[0]["path"].split("/") if x][:1]
            return "/" + seg[0] + "/*" if seg and not seg[0].startswith("{") else "/"

        def module(pid):
            return self.procs[pid].get("module")
        return (("route", segment), ("module", module))

    def _group_processes(self, rolled, shown, budget):
        """Collapse the deepest processes in view into groups until the view fits the node budget: by
        first route segment, else by module, else into ID-ordered chunks. Each group is one node
        labelled with its member count; its edges are the members' edges."""
        depth = max((self.procs[x]["level"] for x in shown if x in self.procs), default=0)
        cands = sorted(x for x in shown if x in self.procs and self.procs[x]["level"] == depth)
        fixed = len(shown) - len(cands)
        avail = max(budget - fixed, 1)
        if len(cands) <= avail:
            return
        chosen = None
        for kind, fn in self._group_key_fns():
            keys = {x: fn(x) for x in cands}
            if any(v is None for v in keys.values()):
                continue
            groups = OrderedDict()
            for x in cands:
                groups.setdefault(keys[x], []).append(x)
            if 1 < len(groups) <= avail:
                chosen = (kind, groups)
                break
        if chosen is None:                        # equal chunks in name order
            byname = sorted(cands, key=lambda x: (self.name(x), x))
            n = min(avail, len(cands))
            size = -(-len(cands) // n)
            groups = OrderedDict((f"#{i + 1}", byname[i * size:(i + 1) * size]) for i in range(n) if byname[i * size:(i + 1) * size])
            chosen = ("chunk", groups)
        kind, groups = chosen
        # collapse the largest groups first, only as far as needed
        order = sorted(groups.items(), key=lambda kv: (-len(kv[1]), str(kv[0])))
        count = len(shown)
        for key, members in order:
            if count <= budget:
                break
            if len(members) < 2:
                continue
            gid = sid("proc", "group", *members)
            names = sorted(self.name(m) for m in members)
            lab = (f"{key} handlers" if kind == "route" else f"{key}" if kind == "module" else f"{_short(names[0], 24)} .. {_short(names[-1], 24)}") + f" (+{len(members)})"
            self.groups[gid] = (lab, list(members))
            for victim in members:
                for k in [k for k in rolled if victim in k]:
                    fs = rolled.pop(k)
                    nk = tuple(gid if x == victim else x for x in k)
                    if nk[0] != nk[1]:
                        rolled.setdefault(nk, []).extend(fs)
                shown.discard(victim)
            shown.add(gid)
            count = len(shown)

    def _emit(self, title, rolled, shown, summaries, labeller, extra_nodes=(), extra_edges=(), legend_extra=()):
        out = [f"%% {_seq_text(title, 120)}", "flowchart LR", "  classDef oos fill:#eeeeee,stroke:#999999,stroke-dasharray:2 2,color:#777777"]
        placed, emitted = set(), []
        bnds = {b["id"]: b for b in self.ir["boundaries"]}
        home = {}                                  # each element is drawn in the smallest boundary holding it
        member_home = {}
        for b in sorted(bnds.values(), key=lambda b: (len(b["contains"]), b["id"])):
            for m in b["contains"]:
                member_home.setdefault(m, b["id"])
                if m in shown:
                    home.setdefault(m, b["id"])
        for gid, (_lab, members) in self.groups.items():
            hs = {member_home.get(m) for m in members}
            if gid in shown and len(hs) == 1 and None not in hs:
                home[gid] = hs.pop()
        kids = {}
        for b in bnds.values():
            if b.get("parent") in bnds:
                kids.setdefault(b["parent"], []).append(b["id"])

        def node(m):
            if m in self.groups:
                return f'{_mm(m)}(["{_label(self.groups[m][0])}"])'
            return labeller(m)

        def has_content(bid):
            return any(h == bid for h in home.values()) or any(has_content(k) for k in kids.get(bid, []))

        def emit_boundary(bid, depth):
            b = bnds[bid]
            pad = "  " * depth
            out.append(f'{pad}subgraph {_mm(bid)}["{_label(b["name"])}"]')
            for k in sorted(kids.get(bid, [])):
                if has_content(k):
                    emit_boundary(k, depth + 1)
            for m in sorted(x for x, h in home.items() if h == bid):
                out.append(pad + "  " + node(m)); placed.add(m)
            out.append(f"{pad}end")
            emitted.append(bid)
        for bid in sorted((b for b in bnds if bnds[b].get("parent") not in bnds), key=lambda b: (-len(bnds[b]["contains"]), b)):
            if has_content(bid):
                emit_boundary(bid, 1)
        for m in sorted(shown - placed):
            if m in summaries:
                lab = ("other external services" if m.startswith("ext") else "other data stores") + f" (+{summaries[m]})"
                out.append(f'  {_mm(m)}["{lab}"]' if m.startswith("ext") else f'  {_mm(m)}[("{lab}")]')
            else:
                out.append("  " + node(m))
        out += ["  " + n for n in extra_nodes]
        edges = sorted(rolled.items())
        omitted = 0
        if len(edges) > EDGE_BUDGET:
            # every drawn node keeps its heaviest edge; the rest of the budget goes by weight
            heavy = sorted(edges, key=lambda kv: (-len(kv[1]), kv[0]))
            keep = []
            for n in sorted(shown):
                best = next((kv for kv in heavy if n in kv[0]), None)
                if best is not None and best not in keep:
                    keep.append(best)
            for kv in heavy:
                if len(keep) >= EDGE_BUDGET:
                    break
                if kv not in keep:
                    keep.append(kv)
            omitted = len(edges) - len(keep)
            edges = sorted(keep)
        link, thick, any_inferred_edge = 0, [], False
        for (s, t), fs in edges:
            labels = sorted({self.edge_label(f, 56) for f in fs})
            lab = self.link_tag(fs) + "<br/>".join(labels[:3]) + ("<br/>..." if len(labels) > 3 else "")
            inferred = all(f["origin"] == "inferred" for f in fs)
            any_inferred_edge |= inferred
            out.append(f'  {_mm(s)} {"-.->" if inferred else "-->"}|"{lab}"| {_mm(t)}')
            if any(f["encryption"] == "none" and f["protocol"] != "in_process" and any(c in SENSITIVE_CLASSES for c in (f.get("payload") or {}).get("data_classes", [])) for f in fs):
                thick.append(link)
            link += 1
        for s_, t_, lab, heavy in extra_edges:
            out.append(f'  {s_} -.->|"{_label(lab, 120)}"| {t_}')
            if heavy:
                thick.append(link)
            link += 1
        if thick:
            out.append(f"  linkStyle {','.join(map(str, thick))} stroke-width:4px")
        inferred_nodes = [n for n in sorted(shown) if n in self.nodes and self.nodes[n]["origin"] == "inferred"]
        for n in inferred_nodes:
            out.append(f"  style {_mm(n)} stroke-dasharray: 5 5")
        for bid in emitted:
            out.append(f"  style {_mm(bid)} stroke-dasharray: 8 4,fill:none")
        if omitted:
            out.append(f'  note_omitted["{omitted} lower-weight flows not drawn (edge budget {EDGE_BUDGET}); all are in model.ir.json"]')
            out.append("  style note_omitted stroke-dasharray: 3 3,fill:none")
        # the legend lists only the notations this diagram uses
        legend = []
        kinds = {n.split(":")[0] for n in shown}
        if "ext" in kinds:
            legend.append('lg_e["External entity"]')
        if "proc" in kinds:
            legend.append('lg_p(["Process"])')
        if "store" in kinds:
            legend.append('lg_s[("Data store")]')
        if emitted:
            legend.append('lg_b["dashed box: trust boundary"]')
        if inferred_nodes:
            legend.append('lg_i["dashed outline: inferred element"]')
        if any_inferred_edge:
            legend.append('lg_f["dashed arrow: inferred flow"]')
        if any(self.link_tag(fs) for (_s, _t), fs in edges):
            legend.append('lg_t["⟨TLS auth:token⟩ on a flow: transport and authentication where it crosses a boundary; ? = unknown"]')
        if thick:
            legend.append('lg_k["thick line: see its label"]')
        if summaries or self.groups.keys() & shown or any("(+" in labeller(m) for m in shown if m in self.procs):
            legend.append('lg_n["(+N): N elements collapsed into this one"]')
        if self.oos_nodes & shown:
            legend.append('lg_o["grey dotted: out of scope (human decision)"]:::oos')
        legend += list(legend_extra)
        if legend:
            out += ['  subgraph legend["Legend"]'] + ["    " + x for x in legend] + ["  end", "  style legend stroke-dasharray: 8 4,fill:none"]
        return "\n".join(out) + "\n"

    def dfd(self, level, title, focus=None):
        """Flows rolled up to `level`. With focus=<L1 id>: that process's L2 children and their neighbours."""
        self.groups = {}
        rolled, shown = self._rollup(level, focus)
        summaries = self._budget(rolled, shown)
        return self._emit(title, rolled, shown, summaries, self._node_with_count)

    def threat_model(self, rows, title):
        """Black Duck's threat-model diagram on the L1 component view: threat-agent groups and where they
        start, asset badges on the elements that hold them, blocking controls on inbound edges, and
        paths that reach an asset with no stopping control marked in text and line weight."""
        rows = rows if rows is not None else trace.matrix_rows(self.ir)
        keys = self.keys()
        self.groups = {}
        rolled, shown = self._rollup(1)
        groups = trace.agent_groups(self.ir)
        summaries = self._budget(rolled, shown, extra=len(groups) + 1)
        short = {"data": lambda a: a["data_classes"][0].upper() if a["data_classes"][0] in ("pii",) else a["data_classes"][0].capitalize(),
                 "credential": lambda a: "Secret", "privileged_function": lambda a: "Priv. function"}

        def holder(n):
            return n if n in self.stores or n in self.ents else (self.ancestor_at(n, 1) if n in self.procs else n)
        badges = {}
        for a in sorted(self.ir["assets"], key=lambda a: keys[a["id"]]):
            for h in a["held_by"]:
                badges.setdefault(holder(h), [])
                tag = f"{keys[a['id']]} {short.get(a['kind'], lambda a: a['kind'])(a)}"
                if tag not in badges[holder(h)]:
                    badges[holder(h)].append(tag)

        def labeller(m):
            base = self._node_with_count(m)
            if m not in badges:
                return base
            lab = self.display.get(m, m) + " · " + ", ".join(badges[m][:4]) + (" …" if len(badges[m]) > 4 else "")
            return self.mm_node(m, lab)

        def blocking_prefix(fs):
            cs = sorted({c for f in fs for c in f["controls"] if self.ctl.get(c, {}).get("kind") in BLOCKING_KINDS}, key=lambda c: keys.get(c, c))
            return "".join(f"⟨{keys[c]} {self.ctl[c]['kind']}⟩ " for c in cs[:3])
        orig = self.link_tag
        self.link_tag = lambda fs: blocking_prefix(fs) + orig(fs) if any(f["source"] in self.inbound for f in fs) else orig(fs)
        try:
            missing = {}
            for r in rows:
                if r["control_status"] == "MISSING" and r["path_ids"]:
                    gk = trace.agent_group_key({k: v for k, v in [(x, y) for x, y in next(a for a in self.ir["threat_agents"] if a["id"] == r["agent_id"]).items()]})
                    missing.setdefault(gk, set()).add(keys[r["asset_id"]])
            extra_nodes, extra_edges = [], []
            for gk, members in groups.items():
                m0 = members[0]
                gid = "agent_" + keys[m0["id"]]
                cls = m0.get("canonical_class", "").replace("_", " ")
                extra_nodes.append(f'{gid}>"{_label(keys[m0["id"]] + " " + m0["name"] + (f" (x{len(members)})" if len(members) > 1 else "") + (" - " + cls if cls else ""), 90)}"]')
                if m0.get("origin") == "inferred":
                    extra_nodes.append(f"style {gid} stroke-dasharray: 5 5")
                grouped = {x: gid_ for gid_, (_l, ms) in self.groups.items() for x in ms}
                starts = sorted({grouped.get(h, h) for h in (holder(e) if e in self.procs else e for m in members for e in m["entry"])} & (shown | set(self.ents)))
                for st in starts[:6]:
                    if st not in shown:
                        continue
                    lab = "missing control: " + ",".join(sorted(missing[gk])) if gk in missing else "starts here"
                    extra_edges.append((gid, _mm(st), lab, gk in missing))
            used = sorted({c for (_s, _t), fs in rolled.items() for f in fs if any(x in self.inbound for x in (f["source"],)) for c in f["controls"] if self.ctl.get(c, {}).get("kind") in BLOCKING_KINDS}, key=lambda c: keys[c])
            if used:
                lines = [f"{keys[c]} {self.ctl[c]['name']} ({self.ctl[c]['kind']}, {len(self.ctl[c]['applies_to'])} entry points)" for c in used[:8]]
                extra_nodes.append(f'controls_key["{_label("Blocking controls: " + "; ".join(lines), 400)}"]')
                extra_nodes.append("style controls_key fill:none,stroke-dasharray: 3 3")
            legend = ['lg_a>"Threat agent group (dashed: inferred)"]', 'lg_m["missing control: A# = the agent reaches asset A# with no control that stops it"]',
                      'lg_x["· A# = asset held here; ⟨C# authn⟩ = blocking control on the edge"]']
            return self._emit(title, rolled, shown, summaries, labeller, extra_nodes, extra_edges, legend)
        finally:
            self.link_tag = orig

    def _node_with_count(self, nid):
        if nid in self.procs and self.procs[nid]["level"] < 2 and self.children.get(nid):
            hidden = sum(1 for c in self.children[nid] if c not in self.infra_procs)
            if hidden:
                return self.mm_node(nid, f'{_short(self.procs[nid]["name"], LABEL_MAX - 6)} (+{hidden})')
        return self.mm_node(nid)

    # ================================================================ sequence
    def sequence(self, ep):
        """Caller -> controls (registration order) -> handler -> called modules -> reached stores/services."""
        flows = self.ir["flows"]
        hp = ep["process"]
        client = next((f["source"] for f in sorted(flows, key=lambda f: f["id"]) if f["target"] == hp and f["source"] in self.inbound), None)
        chain = list(ep.get("call_chain") or [hp])
        allowed = set(chain) | set(ep.get("reaches") or [])
        parts = ([client] if client else []) + list(ep["controls"]) + [p for p in chain]
        lines, budget = [], 16
        for pid in chain:
            outgoing = [f for f in flows if f["source"] == pid and f["target"] in allowed and f["target"] != client and f["protocol"] != "in_process"]
            reads = [f for f in flows if f["target"] == pid and f["source"] in self.stores and f["source"] in allowed]
            for f in sorted(outgoing + reads, key=lambda f: (f["evidence"][0]["path"], f["evidence"][0]["start_line"], f["id"])):
                if budget <= 0:
                    break
                other = f["source"] if f["target"] == pid else f["target"]
                if other not in parts:
                    parts.append(other)
                if f["target"] == pid:
                    lines.append(f"  {_mm(pid)}->>{_mm(other)}: read")
                    lines.append(f"  {_mm(other)}-->>{_mm(pid)}: {_seq_text(self.edge_label(f))}")
                else:
                    lines.append(f"  {_mm(pid)}->>{_mm(other)}: {_seq_text(self.edge_label(f))}")
                    if f["direction"] == "request_response" and other not in self.procs:
                        lines.append(f"  {_mm(other)}-->>{_mm(pid)}: response")
                budget -= 1
        out = [f"%% Control flow: {_seq_text(ep['method'] + ' ' + ep['path'], 120)}", "sequenceDiagram", "  autonumber"]
        for p in parts:
            kind = "actor" if p == client else "participant"
            nm = self.ctl[p]["name"] + (" (conditional)" if self.ctl[p].get("conditional") else "") if p in self.ctl else self.name(p)
            out.append(f"  {kind} {_mm(p)} as {_seq_text(nm, 50)}")
        prev = _mm(client) if client else None
        for c in ep["controls"]:
            if prev:
                out.append(f"  {prev}->>{_mm(c)}: {_seq_text(ep['method'] + ' ' + ep['path'], 50)} ({self.ctl[c]['kind']})")
            if self.ctl[c]["kind"] in BLOCKING_KINDS and client:
                out.append(f"  opt {self.ctl[c]['kind']} fails")
                out.append(f"    {_mm(c)}-->>{_mm(client)}: rejected")
                out.append("  end")
            prev = _mm(c)
        if prev:
            out.append(f"  {prev}->>{_mm(hp)}: {'dispatch' if ep['controls'] else _seq_text(ep['method'] + ' ' + ep['path'], 50)}")
        for a, b in zip(chain, chain[1:]):
            if any(f["source"] == a and f["target"] == b for f in flows):
                out.append(f"  {_mm(a)}->>{_mm(b)}: call")
        out += lines
        if client:
            out.append(f"  {_mm(hp)}-->>{_mm(client)}: response")
        return "\n".join(out) + "\n"

    # ================================================================ STRIDE
    def stride(self):
        rows = []
        oos = self.oos_nodes
        for w in sorted(self.ir["weaknesses"], key=lambda w: (SEVERITY_ORDER.get(w["severity"], 9), w["kind"], w["id"])):
            if w["applies_to"] and all(x in oos or self.eps.get(x, {}).get("process") in oos for x in w["applies_to"]):
                continue
            ev = w["evidence"][0]
            on = ", ".join(_short(self.name(x), 40) for x in w["applies_to"][:3])
            rows.append((0 if w["severity"] in ("high", "medium") else 3, [w["name"], f"Weakness ({w['severity']})", " ".join(w["stride"]), "-", "-", on or "-",
                                                                         f"{w['cwe']} {WEAKNESSES[w['kind']][3]} at {ev['path']}:{ev['start_line']}"]))
        for e in self.ir["entities"]:
            if e["id"] in oos:
                continue
            hint = "inbound caller: verify authentication on every entry point" if e["id"] in self.inbound else \
                "outbound dependency: confirm credential storage, TLS and timeouts" + (" (LLM API: check what data is sent)" if e.get("kind") == "llm_api" else "")
            rows.append((2, [e["name"], "External entity", STRIDE_BY_TYPE["ext"], "-", "-", "-", hint]))
        for s in self.ir["stores"]:
            if s["id"] in oos:
                continue
            inb = ", ".join(b["name"] for b in self.ir["boundaries"] if s["id"] in b["contains"]) or "no boundary"
            sens = [c for c in s["data_classes"] if c in SENSITIVE_CLASSES]
            rows.append((1 if sens else 2, [s["name"], "Data store", STRIDE_BY_TYPE["store"], ", ".join(s["data_classes"]) or "-", f"in {inb}", f"encryption at rest: {s['encryption_at_rest']}",
                                            "holds sensitive data: confirm encryption at rest, access control and retention" if sens else ""]))
        for f in self.ir["flows"]:
            if f["protocol"] == "in_process" or f["id"] in oos or f["source"] in oos or f["target"] in oos:
                continue
            dc = (f.get("payload") or {}).get("data_classes", [])
            hints, rank = [], 2
            if f["target"] in self.ents and any(c in SENSITIVE_CLASSES for c in dc):
                hints.append("EXIT POINT: sensitive data leaves the system" + (" to an LLM API" if self.nodes[f["target"]].get("kind") == "llm_api" else "")); rank = 0
            if f["crosses_boundary"] and f["source"] in self.inbound and not any(self.ctl[c]["kind"] in BLOCKING_KINDS for c in f["controls"]):
                hints.append("inbound crossing without authentication"); rank = min(rank, 1)
            if f["crosses_boundary"] and (f["authentication"] == "unknown" or f["encryption"] == "unknown"):
                hints.append(f"authentication={f['authentication']}, encryption={f['encryption']}: question for the team"); rank = min(rank, 1)
            rows.append((rank, [f"{self.name(f['source'])} -> {self.name(f['target'])}", "Data flow" + (" (inferred)" if f["origin"] == "inferred" else ""), STRIDE_BY_TYPE["flow"], ", ".join(dc) or "-",
                                ", ".join(self.bnames.get(b, b) for b in f["crosses_boundary"]) or "-", ", ".join(self.ctl[c]["name"] for c in f["controls"]) or "none", "; ".join(hints)]))
        for p in self.ir["processes"]:
            if p["level"] != 2 or p["id"] in self.infra_procs or p["id"] in oos:
                continue
            eps = [x for x in self.ir["entry_points"] if x["process"] == p["id"]]
            c = ", ".join(dict.fromkeys(self.ctl[x]["name"] for e in eps for x in e["controls"])) if eps else "n/a (internal)"
            rows.append((2, [p["name"], "Process", STRIDE_BY_TYPE["proc"], "-", "-", c or "none", "entry point" if eps else ""]))
        head = ["# STRIDE per element", "", (("Out of scope by team decision and not listed: " + ", ".join(cell(self.name(x)) for x in sorted(self.out_of_scope)) + ". ") if self.out_of_scope else "") +
                "Weaknesses first (by severity), then exit points and unanswered link questions, then the rest. "
                "STRIDE letters: " + ", ".join(f"{k} {v}" for k, v in STRIDE_LETTERS.items()) + ". Risk ratings are left to the team.", "",
                "| Element | Type | STRIDE | Data classes | Boundary crossings | Existing controls / applies to | Notes |", "|---|---|---|---|---|---|---|"]
        body = ["| " + " | ".join(cell(x) for x in r) + " |" for _, r in sorted(rows, key=lambda x: x[0])]
        assets = ["", "## Data assets", "", "| Data class | Processed by | Stored in | Leaves the system via |", "|---|---|---|---|"]
        for a in self.ir["assets"]:
            if a["kind"] != "data":
                continue
            cls = a["data_classes"][0]
            exits = sorted({self.name(f["target"]) for f in self.ir["flows"] if f["target"] in self.ents and cls in (f.get("payload") or {}).get("data_classes", [])})
            assets.append("| " + " | ".join(cell(x) for x in [cls, self._names(a["processed_by"]), self._names(a["held_by"]), ", ".join(exits) or "-"]) + " |")
        return "\n".join(head + body + assets) + "\n"

    def _names(self, ids, n=8):
        return (", ".join(self.name(x) for x in ids[:n]) + (f" (+{len(ids) - n})" if len(ids) > n else "")) if ids else "-"

    # ================================================================ traceability matrix
    def keys(self):
        """Per-run display keys: T# per threat-agent group, A# per asset, C# per control, Z# per trust zone.
        Labels only; IDs stay content-addressed and are what JSON and diff use."""
        if not hasattr(self, "_keys"):
            k = {}
            for i, (gk, members) in enumerate(trace.agent_groups(self.ir).items(), 1):
                for m in members:
                    k[m["id"]] = f"T{i}"
            for prefix, coll in (("A", "assets"), ("C", "controls"), ("Z", "boundaries")):
                for i, n in enumerate(sorted(self.ir[coll], key=lambda n: n["id"]), 1):
                    k[n["id"]] = f"{prefix}{i}"
            self._keys = k
        return self._keys

    def matrix(self, rows=None, mode="flow"):
        rows = rows if rows is not None else trace.matrix_rows(self.ir, mode)
        keys = self.keys()
        agents = {a["id"]: a for a in self.ir["threat_agents"]}
        assets = {a["id"]: a for a in self.ir["assets"]}
        groups = trace.agent_groups(self.ir)
        group_of = {m["id"]: gk for gk, ms in groups.items() for m in ms}
        assessed = {a["row_id"]: a for a in self.ir.get("assessments", [])}
        weak = {w["id"]: w for w in self.ir["weaknesses"]}
        # one row per (agent group, asset): the worst member's path
        best = OrderedDict()
        for r in rows:
            key = (group_of[r["agent_id"]], r["asset_id"])
            cur = best.get(key)
            rank = (trace.STATUS_RANK[r["control_status"]], len(r["path_ids"]), r["agent_id"])
            if cur is None or rank < cur[0]:
                best[key] = (rank, r)
        grouped = sorted((v[1] for v in best.values()), key=lambda r: (trace.STATUS_RANK[r["control_status"]], keys[r["agent_id"]], keys[r["asset_id"]]))
        shown = [r for r in grouped if r["control_status"] != "UNREACHABLE"]
        unreachable = [r for r in grouped if r["control_status"] == "UNREACHABLE"]
        counts = Counter(r["control_status"] for r in grouped)
        names = lambda ids: ", ".join(f"{keys.get(c, '')} {self.ctl[c]['name']}".strip() for c in ids) or "-"  # noqa: E731
        out = ["# Control-path traceability matrix", "",
               "Black Duck's matrix: for each threat agent and asset, follow the flow-of-control path from where the agent starts to an element holding "
               "(else processing) the asset, and record whether the controls on that path are missing or weak. One row per agent group and asset, "
               "worst first. The path shown crosses the fewest blocking controls (authentication, authorization) that the agent does not already hold. "
               "Attack, attack vector, impact, likelihood and mitigation are left to the team; `traceability-matrix.csv` has those columns empty for them to fill.", "",
               f"Reach mode `{mode}`. {len(rows)} agent and asset pairs evaluated, shown as {len(shown)} rows for {len(groups)} agent groups; "
               f"{len(unreachable)} group and asset pairs have no modelled path. "
               + ", ".join(f"{counts[s]} {s}" for s in trace.STATUS_RANK if counts[s] and s != "UNREACHABLE") + ".", "",
               "Control status: **MISSING** no control on the path stops this agent; **WEAK** a stopping control is on the path but a detected weakness or a "
               "conditional registration may let the agent past it; **UNVERIFIED** a stopping control is on the path but a link's authentication or encryption is unknown; "
               "**PRESENT** a stopping control is on the path (whether it halts this agent is the team's call); **INSIDE HOLDER** the agent starts where the asset is held."
               + (" Out of scope by team decision: " + ", ".join(cell(self.name(x)) for x in sorted(self.out_of_scope)) + "; rows whose path passes them say so." if self.out_of_scope else ""), "",
               "| Key | Threat agent | Class | Asset | Attack surface | Weakest path | Control status | Blocking | Passed by agent | Mitigating | Weaknesses on path | Explanation |",
               "|---|---|---|---|---|---|---|---|---|---|---|---|"]
        for r in shown:
            ag, a = agents[r["agent_id"]], assets[r["asset_id"]]
            n = len(groups[group_of[ag["id"]]])
            surf = r["attack_surface"]["label"] + (f"; also via {len(r['also_via']) - 1} more entry points with no control that stops this agent" if len(r["also_via"]) > 1 else "")
            status = r["control_status"] + (" (authorization not detected)" if r["verdict_code"] == "authn_only" else "")
            note = r["verdict_text"]
            through = [x for x in r["path_ids"] if x in self.oos_nodes]
            if through:
                note += "; the path passes out-of-scope " + ", ".join(self.name(x) for x in through)
            if r["row_id"] in assessed:
                x = assessed[r["row_id"]]
                note = f"team: {x['status']}" + (f" ({x['note']})" if x.get("note") else "") + ("; STALE, the path changed" if x.get("stale") else "")
            path = self.name(r["path_ids"][0]) + " (inside)" if len(r["path_ids"]) == 1 else " -> ".join(self.name(x) for x in r["path_ids"])
            out.append("| " + " | ".join(cell(x) for x in [
                f"{keys[ag['id']]}x{keys[a['id']]}", ag["name"] + (f" (x{n})" if n > 1 else ""), ag.get("canonical_class", "-"), a["name"], surf, path, status,
                names(r["blocking_control_ids"]), names(r["passed_control_ids"]), names(r["mitigating_control_ids"]),
                ", ".join(sorted({weak[w]["cwe"] for w in r["weakness_ids"]})) or "-", note]) + " |")
        if unreachable:
            out += ["", "## Pairs with no modelled path", "", "These agent groups cannot reach these assets over the modelled flows. Absence of a modelled path is not proof of safety.", ""]
            by_agent = OrderedDict()
            for r in unreachable:
                by_agent.setdefault(keys[r["agent_id"]] + " " + agents[r["agent_id"]]["name"], []).append(keys[r["asset_id"]] + " " + assets[r["asset_id"]]["name"])
            for ag, al in by_agent.items():
                out.append(f"- {cell(ag)}: {cell(', '.join(al))}")
        unguarded = OrderedDict()
        for r in rows:
            if r["also_via"] and not agents[r["agent_id"]].get("passes_controls"):
                unguarded.setdefault(r["asset_id"], set()).update(r["also_via"])
        if unguarded:
            eps = {e["id"]: e for e in self.ir["entry_points"]}
            out += ["", "## Unguarded entry points per asset", "", "Entry points an unauthenticated caller can use with no blocking control on the way, whose handler reaches the asset.", "",
                    "| Asset | Entry points |", "|---|---|"]
            for aid in sorted(unguarded, key=lambda a: keys[a]):
                lst = sorted(f"{eps[e]['method']} {eps[e]['path']}" for e in unguarded[aid])
                out.append(f"| {cell(keys[aid] + ' ' + assets[aid]['name'])} | {cell(', '.join(lst[:15]) + (f' (+{len(lst) - 15})' if len(lst) > 15 else ''))} |")
        out += ["", "## Threat agent profiles", "", "Agents with the same access, held controls, goals and origin produce the same rows and are shown as one group.", "",
                "| Key | Agent | Class | Access | Members (starting location) | Holds | Goals | Motivation | Capability | Origin |", "|---|---|---|---|---|---|---|---|---|---|"]
        for gk, members in groups.items():
            m0 = members[0]
            locs = ", ".join(self.bnames.get(m.get("location"), "outside all boundaries") for m in members[:6]) + (f" (+{len(members) - 6})" if len(members) > 6 else "")
            out.append("| " + " | ".join(cell(x) for x in [keys[m0["id"]], m0["name"] + (f" (x{len(members)})" if len(members) > 1 else ""), m0.get("canonical_class", "-"), m0["access"],
                                                         locs, ", ".join(m0.get("passes_controls", [])) or "-", "; ".join(m0["goals"]),
                                                         m0.get("motivation", "-"), m0.get("capability", "-"), m0["origin"]]) + " |")
        out += ["", "## Assets", "", "| Key | Asset | Kind | Data classes | Held by | Processed by |", "|---|---|---|---|---|---|"]
        for a in sorted(self.ir["assets"], key=lambda a: keys[a["id"]]):
            out.append("| " + " | ".join(cell(x) for x in [keys[a["id"]], a["name"], a["kind"], ", ".join(a["data_classes"]), self._names(a["held_by"]), self._names(a["processed_by"])]) + " |")
        return "\n".join(out) + "\n"

    # ================================================================ report
    def _status_and_inputs(self, idx, facts, matrix_rows):
        """Black Duck's five steps (scoping, data gathering, system model, attack model, risk analysis):
        what the tool did for each and what is left to the team; then scope and inputs."""
        ir = self.ir
        prov = ir["provenance"]
        scope = prov.get("scope", {})
        oos = scope.get("out_of_scope_elements", [])
        groups = trace.agent_groups(ir)
        counts = Counter(r["control_status"] for r in matrix_rows)
        assessed = sum(1 for a in ir.get("assessments", []) if not a.get("stale"))
        stale = sum(1 for a in ir.get("assessments", []) if a.get("stale"))
        ev_paths = sorted({e["path"] for f in facts.facts for e in f["evidence"] if e["path"] != "."})
        deploy = [p for p in ev_paths if re.search(r"(^|/)(docker-compose|compose)[^/]*\.ya?ml$|(^|/)Dockerfile|\.tf$", p) or p in idx.k8s_files]
        manifests = [p for p in ev_paths if re.search(r"(^|/)(package\.json|pyproject\.toml|requirements[^/]*\.txt|go\.mod|pom\.xml|build\.gradle|[^/]+\.csproj)$", p)]
        code = [p for p in ev_paths if p in idx.files]
        silent = sorted(p for p, sf in idx.files.items() if not sf.is_test and p not in set(ev_paths))
        main_eps = [e for e in ir["entry_points"] if not e.get("infrastructure")]
        out = ["## Threat model status", "",
               "Black Duck's five steps (scoping, data gathering, system model, attack model, risk analysis; single source, see docs/threat-modeling-alignment.md) and how far this run takes each.", "",
               "| Step | Done by the tool | Left to the team |", "|---|---|---|",
               f"| 1. Scoping | include {', '.join(scope.get('include') or ['**'])}; exclude {', '.join(scope.get('exclude') or []) or 'nothing'}; {len(oos)} elements marked out of scope | agree scope and depth with stakeholders; record it with `mark_out_of_scope` |",
               f"| 2. Data gathering | {len(code)} source files, {len(deploy)} deployment descriptors and {len(manifests)} manifests produced facts | interviews, architecture documents, runtime configuration not in the repository |",
               f"| 3. System model | {len(ir['processes'])} processes, {len(ir['stores'])} data stores, {len(ir['entities'])} external entities, {len(ir['boundaries'])} trust boundaries, {len(ir['flows'])} flows; diagrams/dfd-*.mmd, diagrams/threat-model.mmd | review names, boundaries and anything listed under Gaps |",
               f"| 4. Attack model | {len(groups)} threat-agent groups, {len(ir['assets'])} assets, {len(main_eps)} entry points | add agents with motivation and capability, and assets code cannot show (`add_threat_agent`, `add_asset`) |",
               f"| 5. Risk analysis | not performed by the tool: {counts['MISSING']} MISSING, {counts['WEAK']} WEAK, {counts['UNVERIFIED']} UNVERIFIED rows in traceability-matrix.md; {assessed} assessed by the team{f', {stale} stale' if stale else ''} | rate likelihood and impact, decide mitigations, record decisions with `assess` |",
               "", "## Scope", ""]
        out.append(f"Analyzed `{cell(prov['generated_from'])}` at depth {scope.get('depth', 2)} (L0 context, L1 components, L2 handlers and modules). Include globs: {', '.join(scope.get('include') or ['**'])}. Exclude globs: {', '.join(scope.get('exclude') or []) or 'none'}.")
        if oos:
            out += ["", "| Out of scope | Reason | Decided by |", "|---|---|---|"]
            reasons = scope.get("out_of_scope_reasons", {})
            for x in oos:
                r = reasons.get(x, {})
                out.append("| " + " | ".join(cell(v) for v in [self.name(x), r.get("reason", "-") or "-", r.get("author", "-") or "-"]) + " |")
        out += ["", "## Inputs (data gathering)", "", "What the model was built from. The logical view comes from source code; the deployment view from descriptors; overrides record human decisions.", "",
                "| Input | Files | Examples |", "|---|---|---|"]
        for label, files in (("Source code (logical view)", code), ("Deployment descriptors (deployment view)", deploy), ("Dependency manifests", manifests),
                             ("Overrides (human decisions)", [prov["overrides_file"]] if prov.get("overrides_file") else []),
                             ("Source files read, nothing recognized", silent)):
            out.append(f"| {label} | {len(files)} | {cell(', '.join(files[:4]) + (' ...' if len(files) > 4 else '')) or '-'} |")
        return out

    def _components(self, facts):
        """Third-party components (Black Duck's dependency analysis input): declared packages and the role
        a recognizer gave them. No vulnerability lookup: that is SCA's job and would make output time-dependent."""
        roles = {}
        for f in facts.facts:
            pkg = f.get("package")
            if not pkg:
                continue
            if f["kind"] == "store_access":
                roles.setdefault(pkg, set()).add(f"data store client ({f['technology']})")
            elif f["kind"] == "outbound_call":
                roles.setdefault(pkg, set()).add(f"external service client ({f.get('sdk_service') or f.get('host') or 'http'})")
        out = []
        for d in sorted(facts.by_kind("dependencies"), key=lambda d: d["file"]):
            for spec in d["packages"]:
                name, _, ver = spec.rpartition("@") if spec.count("@") and not spec.startswith("@") or spec.count("@") > 1 else (spec, "", "")
                name = name or spec
                out.append((name, ver or "-", d["ecosystem"], d["file"], ", ".join(sorted(roles.get(name, []))) or "-"))
        return out

    def report(self, idx, facts, lint_rows, matrix_rows=None):
        ir = self.ir
        prov = ir["provenance"]
        matrix_rows = matrix_rows if matrix_rows is not None else trace.matrix_rows(ir)
        out = [f"# code2design report: {cell(prov['generated_from'])}", "", f"Commit `{prov['commit'][:12]}`, code2design {prov['tool_version']}, IR {ir['version']}.", ""]
        out += self._status_and_inputs(idx, facts, matrix_rows)
        out += ["", "## Coverage", "", "| Language | Files parsed |", "|---|---|"]
        for lang, n in sorted(idx.counts.items()):
            out.append(f"| {lang} | {n} |")
        out.append(f"| (test files, not modelled) | {sum(1 for f in idx.files.values() if f.is_test)} |")
        for why, n in sorted(Counter(why for _rel, why in idx.unsupported).items()):
            out.append(f"| {cell(why)} | {n} (not analyzed) |")
        out += ["", "Detectors: " + ", ".join(prov["detectors"]), "", "Facts: " + ", ".join(f"{k} {v}" for k, v in sorted(Counter(f["kind"] for f in facts.facts).items())),
                "", "## Model", "", "| Collection | Count |", "|---|---|"]
        for k in ("processes", "entities", "stores", "boundaries", "flows", "entry_points", "controls", "weaknesses", "schemas", "assets", "threat_agents", "gaps"):
            out.append(f"| {k} | {len(ir[k])} |")
        out += ["", "## Attack surface", "", "Entry points are where a threat agent first touches the system; exit points are where data leaves it; dependencies are code the team did not write.", ""]
        by_proto = {}
        for ep in ir["entry_points"]:
            by_proto.setdefault(ep["protocol"], []).append(ep)
        for proto, eps in sorted(by_proto.items()):
            main = [e for e in eps if not e.get("infrastructure")]
            noauth = [e for e in main if not requires_auth([self.ctl[c]["kind"] for c in e["controls"]])]
            public = sum(1 for e in noauth if e["exposure"] == "public")
            cond = sum(1 for e in main if any(self.ctl[c].get("conditional") for c in e["controls"]))
            out.append(f"- **{proto}**: {len(main)} entry points, {len(noauth)} without a detected authentication control ({public} of them published outside the deployment)"
                       + (f", {cond} guarded by conditionally registered middleware" if cond else "") + (f"; {len(eps) - len(main)} infrastructure entry points (health, preflight, docs) not counted" if len(eps) != len(main) else ""))
        listeners = facts.by_kind("listener")
        if listeners:
            out.append("- **listeners**: " + ", ".join(sorted({f"{l['file']} port {l.get('port')}{' (TLS)' if l.get('tls') else ''}" for l in listeners})))
        exits = sorted({self.name(f["target"]) for f in ir["flows"] if f["target"] in self.ents and any(c in SENSITIVE_CLASSES for c in (f.get("payload") or {}).get("data_classes", []))})
        out.append(f"- **exit points carrying sensitive data**: {', '.join(exits) if exits else 'none detected'}")
        deps = facts.by_kind("dependencies")
        if deps:
            out.append(f"- **third-party dependencies**: {sum(len(d['packages']) for d in deps)} declared in {', '.join(sorted({d['file'] for d in deps}))}; those recognized as stores, SDKs or auth middleware appear in the model, the rest are unmodelled attack surface")
        if ir["weaknesses"]:
            sev = Counter(w["severity"] for w in ir["weaknesses"])
            out.append("- **weaknesses**: " + ", ".join(f"{sev[s]} {s}" for s in ("high", "medium", "low", "info") if sev[s]) + " (see stride-table.md and findings.sarif)")
        comps = self._components(facts)
        if comps:
            out += ["", "### Third-party components", "", "Code the team did not write. Roles come from the recognizers; packages with no role are not modelled. Vulnerability status is not looked up (use an SCA tool).", "",
                    "| Package | Declared version | Ecosystem | Manifest | Role in the model |", "|---|---|---|---|---|"]
            for row in comps[:120]:
                out.append("| " + " | ".join(cell(x) for x in row) + " |")
            if len(comps) > 120:
                out.append(f"| ... {len(comps) - 120} more | | | | |")
        out += ["", "### Entry points", "", "| Entry point | Exposure | Controls (registration order) | Reaches |", "|---|---|---|---|"]
        for ep in ir["entry_points"][:80]:
            out.append("| " + " | ".join(cell(x) for x in [f"{ep['method']} {ep['path']}" + (" (path may lack a prefix)" if ep.get("path_gap") else "") + (" (infrastructure)" if ep.get("infrastructure") else "") + (f" (provided by {ep['provided_by']})" if ep.get("provided_by") else ""), ep["exposure"],
                                                         ", ".join(self.ctl[c]["name"] + (" (conditional)" if self.ctl[c].get("conditional") else "") for c in ep["controls"]) or "none",
                                                         self._names([x for x in ep.get("reaches", []) if x not in self.procs], 5)
                                                         + (" (may be incomplete, see below)" if ep.get("reach_gaps") else "")]) + " |")
        if len(ir["entry_points"]) > 80:
            out.append(f"| ... {len(ir['entry_points']) - 80} more | | | |")
        unseen = [g for g in ir["gaps"] if g["kind"] == "unrecognised_route"]
        pathless = [ep for ep in ir["entry_points"] if ep.get("path_gap")]
        if unseen or pathless:
            out += ["", "### Routes that may be missing or shown under the wrong path", "",
                    "The entry points above are the ones the tool recognised. Check these places by hand: routes declared in a way the tool "
                    "does not support are missing with their controls and everything they reach, and a prefix it could not resolve is "
                    "missing from the paths under it.", ""]
            for g in unseen[:40]:
                out.append(f"- {g['path']}:{g.get('line', '')}: {g['detail']}")
            whys = {}
            for ep in pathless:
                whys.setdefault(ep["path_gap"], []).append(f"{ep['method']} {ep['path']}")
            for why, eps in sorted(whys.items()):
                eps = sorted(eps)
                out.append(f"- {', '.join(eps[:4])}{f' (+{len(eps) - 4})' if len(eps) > 4 else ''}: {why}")
        gapped = [ep for ep in ir["entry_points"] if ep.get("reach_gaps")]
        if gapped:
            out += ["", "### Where reach may be incomplete", "",
                    f"{len(gapped)} of {len(ir['entry_points'])} entry points pass through code the tool could not follow to the end. "
                    "What they read, write or call there is missing from the model: check these places by hand. "
                    "An entry point not listed here can still miss something the tool has no sign of (an ORM loading related rows, a "
                    "framework hook that runs around the handler).", "",
                    "| Location | Call | Why | Entry points |", "|---|---|---|---|"]
            places = {}
            for ep in gapped:
                for g in ep["reach_gaps"]:
                    places.setdefault((g["path"], g["line"], g.get("call", ""), g["reason"]), []).append(f"{ep['method']} {ep['path']}")
            rows = sorted(places.items(), key=lambda kv: (-len(kv[1]), kv[0][0], kv[0][1]))
            for (path, line, call, why), eps in rows[:60]:
                eps = sorted(set(eps))
                out.append("| " + " | ".join(cell(x) for x in [f"{path}:{line}", call or "-", why, ", ".join(eps[:4]) + (f" (+{len(eps) - 4})" if len(eps) > 4 else "")]) + " |")
            if len(rows) > 60:
                out.append(f"| ... {len(rows) - 60} more | | | |")
        out += ["", "### Weaknesses", ""] + (["None detected."] if not ir["weaknesses"] else ["| Severity | CWE | Weakness | Location |", "|---|---|---|---|"])
        for w in sorted(ir["weaknesses"], key=lambda w: (SEVERITY_ORDER.get(w["severity"], 9), w["kind"], w["id"]))[:80]:
            ev = w["evidence"][0]
            out.append("| " + " | ".join(cell(x) for x in [w["severity"], w["cwe"], w["name"], f"{ev['path']}:{ev['start_line']}"]) + " |")
        out += ["", "### External entities", "", "| Entity | Kind | Host |", "|---|---|---|"]
        for e in ir["entities"]:
            out.append("| " + " | ".join(cell(x) for x in [e["name"], e["kind"], e.get("host", "-")]) + " |")
        out += ["", "### Data stores", "", "| Store | Technology | Data classes | Encryption at rest | Boundary |", "|---|---|---|---|---|"]
        for s in ir["stores"]:
            tech = s["technology"] + (f" (one of {', '.join(s['candidate_engines'])})" if s.get("candidate_engines") else "")
            out.append("| " + " | ".join(cell(x) for x in [s["name"], tech, ", ".join(s["data_classes"]) or "-", s["encryption_at_rest"], ", ".join(b["name"] for b in ir["boundaries"] if s["id"] in b["contains"]) or "-"]) + " |")
        plan = diagram_plan(ir)
        out += ["", "## Diagrams", "", f"diagrams/dfd-l0.mmd, dfd-l1.mmd and threat-model.mmd; {len(plan['l2'])} L2 views (dfd-l2-*.mmd); "
                f"{len(plan['sequence'])} of {len(ir['entry_points'])} entry points have a sequence diagram (flow-*.mmd), chosen public and unauthenticated first, then by the stores and services they reach. "
                f"Each DFD keeps at most {NODE_BUDGET} nodes and {EDGE_BUDGET} edges: lower-weight elements are collapsed into nodes marked (+N) and omitted flows are counted in a note on the diagram; model.ir.json has everything."]
        if plan["skipped"]:
            names = sorted(f"{e['method']} {e['path']}" for e in plan["skipped"])
            out += ["", f"Entry points with no sequence diagram ({len(names)}): " + cell(", ".join(names[:60]) + (f" (+{len(names) - 60})" if len(names) > 60 else ""))]
        out += ["", "## Lint", ""]
        if not lint_rows:
            out.append("No findings.")
        for sev, rule, _nid, msg in lint_rows[:80]:
            out.append(f"- **{sev}** `{rule}` {msg}")
        if len(lint_rows) > 80:
            out.append(f"- ... {len(lint_rows) - 80} more")
        out += ["", "## Inferred elements (dashed in diagrams)", ""]
        inf = [n for k in ("processes", "entities", "stores", "boundaries", "flows", "threat_agents") for n in ir[k] if n.get("origin") == "inferred"]
        for n in inf[:40]:
            label = n.get("name") or (f"{self.name(n['source'])} -> {self.name(n['target'])}" if "source" in n else n["id"])
            out.append(f"- {label} (confidence {n.get('confidence')}): {n.get('rationale', '')}")
        if len(inf) > 40:
            out.append(f"- ... {len(inf) - 40} more")
        out += ["", "## Gaps and questions", ""]
        for g in ir["gaps"][:80]:
            out.append(f"- `{g['kind']}` {g.get('path', '')}{':' + str(g['line']) if g.get('line') else ''}: {g['detail']}")
        if len(ir["gaps"]) > 80:
            out.append(f"- ... {len(ir['gaps']) - 80} more")
        return "\n".join(out) + "\n"


def diagram_plan(ir):
    """Which L2 views and sequence diagrams a run writes. An L1 gets an L2 only when one of its
    non-infrastructure children takes part in a flow; sequence diagrams follow flow_diagram_order up to
    MAX_FLOW_DIAGRAMS, and the report names the entry points left without one."""
    infra = {e["process"] for e in ir["entry_points"] if e.get("infrastructure")} - {e["process"] for e in ir["entry_points"] if not e.get("infrastructure")}
    in_flow = {f[end] for f in ir["flows"] for end in ("source", "target")}
    l2 = [p["id"] for p in ir["processes"] if p["level"] == 1 and any(c.get("parent") == p["id"] and c["id"] not in infra and c["id"] in in_flow for c in ir["processes"])]
    order = flow_diagram_order(ir)
    return {"l2": l2, "sequence": order[:MAX_FLOW_DIAGRAMS], "skipped": order[MAX_FLOW_DIAGRAMS:]}


def flow_diagram_order(ir):
    """Which entry points get a sequence diagram first: public and unauthenticated, then those that
    reach the most stores and external services, then by path."""
    ctl = {c["id"]: c for c in ir["controls"]}

    def key(e):
        authed = requires_auth([ctl[c]["kind"] for c in e["controls"]])
        return (bool(e.get("infrastructure")), e["exposure"] != "public", authed, -len([x for x in e.get("reaches", []) if not x.startswith("proc")]), e["path"], e["method"], e["id"])
    return sorted(ir["entry_points"], key=key)
