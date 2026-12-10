"""Control-path tracing: the core of the traceability matrix.

Black Duck builds the matrix by taking one threat agent and one asset at a time, following the
flow-of-control path from where the agent starts toward the asset, and recording a row when the
asset is reached without a control (MISSING) or through a control the agent could defeat (WEAK)
(docs/threat-modeling-alignment.md, section "Traceability matrix"). This module computes those rows
from the IR. It decides nothing that needs a person: likelihood, impact, attack and attack vector
are left for the team.

Reach modes:
  flow (default)  follow flows source -> target; the final hop into the asset holder may use either
                  direction (reading data back is still reaching it); data stores are terminal and
                  never passed through; external entities other than the agent's start are never
                  passed through; a third-party agent starts on the response side of the processes
                  that call its entity.
  any             walk flows in either direction (the v0.5 behaviour), kept for comparison.
"""
import hashlib
import heapq
import json
from collections import OrderedDict
from .model import BLOCKING_KINDS, blocking_controls, sid

STATUS_RANK = OrderedDict([("MISSING", 0), ("WEAK", 1), ("UNVERIFIED", 2), ("PRESENT", 3), ("INSIDE HOLDER", 4), ("UNREACHABLE", 5)])
VERDICT_TEXT = {
    "no_blocking_control": "no blocking control on the weakest path: potential attack path",
    "authn_only": "authentication only: no authorization control detected on the path (check object- and function-level access)",
    "inside_holder": "the agent starts at the asset holder: no flow-level control can apply",
    "blocked_unknown": "a blocking control is on the path, but a link's authentication or encryption is unknown",
    "blocked": "a blocking control is on the path; whether it stops this agent is the team's call",
    "unreachable": "no path from this agent to the asset over the modelled flows",
}


def agent_group_key(agent):
    """Agents with equivalent access, held controls, goals and origin produce the same rows; Black Duck
    merges such agents. They stay separate in the IR (their starting boundary differs) and are grouped
    when rendered."""
    return (agent["access"], tuple(sorted(agent.get("passes_controls", []))), tuple(sorted(agent.get("goals", []))), agent.get("origin", "observed"))


def agent_groups(ir):
    groups = OrderedDict()
    for a in sorted(ir["threat_agents"], key=lambda a: a["id"]):
        groups.setdefault(agent_group_key(a), []).append(a)
    return groups


class Tracer:
    def __init__(self, ir, mode="flow"):
        if mode not in ("flow", "any"):
            raise ValueError(f"unknown reach mode {mode!r}")
        self.ir, self.mode = ir, mode
        self.ctl = {c["id"]: c for c in ir["controls"]}
        self.flows = {f["id"]: f for f in ir["flows"]}
        self.procs = {p["id"] for p in ir["processes"]}
        self.stores = {s["id"] for s in ir["stores"]}
        self.ents = {e["id"]: e for e in ir["entities"]}
        self.out_of_scope = set(ir["provenance"].get("scope", {}).get("out_of_scope_elements", []))
        self.eps_of_proc = {}
        for e in sorted(ir["entry_points"], key=lambda e: e["id"]):
            self.eps_of_proc.setdefault(e["process"], []).append(e)
        self.out_adj, self.in_adj = {}, {}
        for f in sorted(ir["flows"], key=lambda f: f["id"]):
            self.out_adj.setdefault(f["source"], []).append(f)
            self.in_adj.setdefault(f["target"], []).append(f)

    # ------------------------------------------------------------ controls
    def effective(self, flow, agent):
        """Controls on a flow that stop this agent: blocking kinds it does not hold, registered unconditionally."""
        held = set(agent.get("passes_controls", []))
        return [c["id"] for c in blocking_controls([self.ctl[c] for c in flow["controls"] if c in self.ctl]) if c["kind"] not in held]

    # ------------------------------------------------------------ starts
    def starts(self, agent):
        """(path prefix, flow ids) pairs where the agent begins."""
        out = []
        for e in sorted(agent["entry"]):
            ent = self.ents.get(e)
            if self.mode == "flow" and ent is not None and agent["access"] == "third_party":
                # a hostile responder acts on the processes that call it, through the response
                for f in self.in_adj.get(e, []):
                    if f["source"] in self.procs:
                        out.append(((e, f["source"]), (f["id"],)))
            else:
                out.append(((e,), ()))
        return out

    def neighbours(self, node, goals):
        if self.mode == "any":
            for f in self.out_adj.get(node, []):
                yield f["target"], f
            for f in self.in_adj.get(node, []):
                yield f["source"], f
            return
        if node in self.stores and node not in goals:
            return                                    # stores are terminal
        for f in self.out_adj.get(node, []):
            yield f["target"], f
        for f in self.in_adj.get(node, []):           # read-back: only as the final hop into a holder
            if f["source"] in goals:
                yield f["source"], f

    # ------------------------------------------------------------ search
    def weakest_path(self, agent, goals):
        """The path from the agent's start to any goal crossing the fewest effective controls; ties by
        length, then by element IDs. Returns (node ids, flow ids, cost) or (None, None, None)."""
        if not goals:
            return None, None, None
        heap = []
        for prefix, flows in self.starts(agent):
            heap.append((sum(1 for f in flows if self.effective(self.flows[f], agent)), len(flows), prefix, flows))
        heapq.heapify(heap)
        best = {}
        while heap:
            cost, hops, path, fl = heapq.heappop(heap)
            cur = path[-1]
            if cur in goals:
                return list(path), list(fl), cost
            if best.get(cur, (1 << 30, 1 << 30)) <= (cost, hops):
                continue
            best[cur] = (cost, hops)
            for nx, f in sorted(self.neighbours(cur, goals), key=lambda x: (x[0], x[1]["id"])):
                if nx in path or (nx in self.ents and nx not in goals) or (nx in self.out_of_scope and nx not in goals):
                    continue
                c = cost + (1 if self.effective(f, agent) else 0)
                heapq.heappush(heap, (c, hops + 1, path + (nx,), fl + (f["id"],)))
        return None, None, None

    # ------------------------------------------------------------ row fields
    def attack_surface(self, agent, path, flow_ids):
        """Where the agent interacts: the entry point it uses, a shell inside the boundary, or a response."""
        if agent["access"] == "third_party" and self.mode == "flow" and flow_ids:
            f = self.flows[flow_ids[0]]
            return {"kind": "outbound_response", "ref": f["id"], "label": f"response to an outbound {f['protocol']} call"}
        if len(path) >= 2 and path[0] in self.ents:
            eps = [e for e in self.eps_of_proc.get(path[1], [])]
            if eps:
                e = eps[0]
                more = f" (+{len(eps) - 1})" if len(eps) > 1 else ""
                return {"kind": "entry_point", "ref": e["id"], "label": f"{e['method']} {e['path']} ({e['protocol']}, {e.get('exposure', 'unknown')}){more}"}
        if path and path[0] in self.procs:
            return {"kind": "inside", "ref": path[0], "label": "inside the boundary (process or container access)"}
        return {"kind": "unknown", "ref": "", "label": "-"}

    def also_via(self, agent, goals):
        """Entry points this agent can call with no effective control whose handler reaches the asset."""
        out = []
        starts = {e for e in agent["entry"] if e in self.ents}
        for e in sorted(self.ir["entry_points"], key=lambda e: e["id"]):
            if e.get("infrastructure"):
                continue
            inbound = [f for f in self.in_adj.get(e["process"], []) if f["source"] in starts]
            if not inbound or any(self.effective(f, agent) for f in inbound):
                continue
            if goals & (set(e.get("reaches", [])) | {e["process"]}):
                out.append(e["id"])
        return out

    def weaknesses_on(self, path, flow_ids):
        nodes = set(path)
        eps = {e["id"] for p in nodes for e in self.eps_of_proc.get(p, [])}
        sources = {self.flows[f]["source"] for f in flow_ids}
        hits = []
        for w in sorted(self.ir["weaknesses"], key=lambda w: w["id"]):
            targets = set(w["applies_to"])
            if targets & (nodes | eps) or (w["kind"] == "unencrypted_transport" and targets & sources):
                hits.append(w["id"])
        return hits

    def row(self, agent, asset):
        goals_held, goals_proc = set(asset["held_by"]), set(asset["processed_by"])
        path, fl, _cost = self.weakest_path(agent, goals_held)
        goals = goals_held
        if path is None:
            path, fl, _cost = self.weakest_path(agent, goals_proc)
            goals = goals_proc
        r = OrderedDict(row_id=sid("trace", *agent["identity"], "|", *asset["identity"]), group_key="/".join([agent_group_key(agent)[0], ",".join(agent_group_key(agent)[1]), agent_group_key(agent)[3]]),
                        agent_id=agent["id"], asset_id=asset["id"])
        if path is None:
            r.update(path_ids=[], flow_ids=[], attack_surface={"kind": "none", "ref": "", "label": "-"}, also_via=[], blocking_control_ids=[], passed_control_ids=[],
                     mitigating_control_ids=[], unknown_link_ids=[], weakness_ids=[], verdict_code="unreachable", control_status="UNREACHABLE")
        else:
            flows = [self.flows[i] for i in fl]
            blocking = list(dict.fromkeys(c for f in flows for c in self.effective(f, agent)))
            held = set(agent.get("passes_controls", []))
            passed = list(dict.fromkeys(c for f in flows for c in f["controls"] if c in self.ctl and self.ctl[c]["kind"] in BLOCKING_KINDS and c not in blocking and self.ctl[c]["kind"] in held))
            mitigating = list(dict.fromkeys(c for f in flows for c in f["controls"] if c in self.ctl and c not in blocking and c not in passed))
            conditional = [c for f in flows for c in f["controls"] if c in self.ctl and self.ctl[c]["kind"] in BLOCKING_KINDS and self.ctl[c].get("conditional")]
            unknown = [f["id"] for f in flows if f["protocol"] != "in_process" and (f["authentication"] == "unknown" or f["encryption"] == "unknown")]
            weak = self.weaknesses_on(path, fl)
            kinds_on_path = {self.ctl[c]["kind"] for f in flows for c in f["controls"] if c in self.ctl}
            if len(path) == 1 and path[0] in goals:
                code = "inside_holder"
            elif not blocking and "authn" in kinds_on_path and "authz" not in kinds_on_path and "authn" in held:
                code = "authn_only"
            elif not blocking:
                code = "no_blocking_control"
            elif unknown:
                code = "blocked_unknown"
            else:
                code = "blocked"
            if code in ("no_blocking_control", "authn_only"):
                status = "MISSING"
            elif code == "inside_holder":
                status = "INSIDE HOLDER"
            elif weak or conditional:
                status = "WEAK"                       # only with evidence: a weakness or a conditional control on the path
            elif code == "blocked_unknown":
                status = "UNVERIFIED"
            else:
                status = "PRESENT"
            r.update(path_ids=path, flow_ids=fl, attack_surface=self.attack_surface(agent, path, fl), also_via=self.also_via(agent, goals),
                     blocking_control_ids=blocking, passed_control_ids=passed, mitigating_control_ids=mitigating, unknown_link_ids=unknown,
                     weakness_ids=weak, verdict_code=code, control_status=status)
        r["verdict_text"] = VERDICT_TEXT[r["verdict_code"]]
        r["path_fingerprint"] = "sha256:" + hashlib.sha256(json.dumps([r["path_ids"], r["blocking_control_ids"], r["verdict_code"]]).encode()).hexdigest()
        return r


def matrix_rows(ir, mode="flow"):
    """Every (threat agent, asset) pair, worst first. JSON and CSV keep every pair; the Markdown view
    groups equivalent agents and collapses unreachable pairs."""
    t = Tracer(ir, mode)
    rows = [t.row(ag, a) for ag in sorted(ir["threat_agents"], key=lambda a: a["id"]) for a in sorted(ir["assets"], key=lambda a: a["id"])]
    return sorted(rows, key=lambda r: (STATUS_RANK[r["control_status"]], r["agent_id"], r["asset_id"]))


def stamp_assessments(ir, rows):
    """Mark declared assessments stale when the path they judged has changed."""
    by_id = {r["row_id"]: r for r in rows}
    stale = []
    for a in ir.get("assessments", []):
        r = by_id.get(a["row_id"])
        if r is None or (a.get("path_fingerprint") and a["path_fingerprint"] != r["path_fingerprint"]):
            stale.append(a["id"])
    return stale


CSV_COLUMNS = ["row_id", "threat_agent", "agent_class", "asset", "asset_kind", "attack", "attack_surface", "attack_goal", "impact", "control", "control_status",
               "weaknesses_on_path", "path", "attack_vector", "skill", "motivation", "discoverability", "probability", "analyst_judgement", "mitigation"]


def csv_rows(ir, rows):
    """Black Duck's matrix columns. Only what code shows is filled; attack, attack vector, impact,
    discoverability, probability, judgement and mitigation are left for the team."""
    names = {n["id"]: n.get("name") or n["id"] for k in ("processes", "entities", "stores", "controls", "assets", "threat_agents", "weaknesses") for n in ir[k]}
    agents = {a["id"]: a for a in ir["threat_agents"]}
    assets = {a["id"]: a for a in ir["assets"]}
    weak = {w["id"]: w for w in ir["weaknesses"]}
    out = []
    for r in rows:
        ag, asset = agents[r["agent_id"]], assets[r["asset_id"]]
        goal = "; ".join(ag.get("goals", []))
        controls = r["blocking_control_ids"] + r["passed_control_ids"]
        out.append(OrderedDict([
            ("row_id", r["row_id"]), ("threat_agent", ag["name"]), ("agent_class", ag.get("canonical_class", "")), ("asset", asset["name"]), ("asset_kind", asset["kind"]),
            ("attack", ""), ("attack_surface", r["attack_surface"]["label"]), ("attack_goal", goal + (" (default)" if goal and ag.get("origin") == "inferred" else "")),
            ("impact", ""), ("control", ", ".join(names.get(c, c) for c in controls) or "none"), ("control_status", r["control_status"]),
            ("weaknesses_on_path", ", ".join(sorted({weak[w]["cwe"] for w in r["weakness_ids"]}))), ("path", " -> ".join(names.get(x, x) for x in r["path_ids"])),
            ("attack_vector", ""), ("skill", ag.get("capability", "")), ("motivation", ag.get("motivation", "")), ("discoverability", ""), ("probability", ""),
            ("analyst_judgement", ""), ("mitigation", ""),
        ]))
    return out
