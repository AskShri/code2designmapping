"""The pipeline as one function, used by the CLI, the evaluation harness and the tests."""
from .index import RepoIndex
from .callgraph import ClassIndex, CallGraph
from .model import FactStore
from .detectors import ALL
from .synth import Synth


def analyze(root, name=None, include=None, exclude=None):
    """-> (index, facts, call graph, IR dict). Deterministic for a given tree."""
    idx = RepoIndex(root, include=include, exclude=exclude)
    idx.classes = ClassIndex(idx)
    facts = FactStore()
    for det in ALL:
        det(idx, facts)
    _expand_relations(facts)
    edges = [(f["file"], f["line"], f["target_file"], f["target_symbol"]) for f in facts.by_kind("call_edge")]
    cg = CallGraph(idx, idx.classes, extra_edges=edges)
    idx.callgraph = cg
    ir = Synth(idx, facts, cg, name=name, scope={"include": include, "exclude": exclude}).build()
    return idx, facts, cg, ir


def _expand_relations(facts):
    """A read of a table whose ORM mapping loads related tables eagerly is a read of those tables too; a delete
    of a row whose mapping cascades is a delete of the related rows; a save of an aggregate root saves the child
    rows it owns."""
    rels = {"eager": {}, "cascade_delete": {}, "cascade_save": {}}
    for r in facts.by_kind("store_relation"):
        rel = rels.get(r["load"])
        if rel is not None and r["target"] not in rel.setdefault(r["source"], []):
            rel[r["source"]].append(r["target"])
    if not any(rels.values()):
        return
    # a child that code also reads or writes directly is an entity of its own, not a row owned by its parent
    direct = {a.get("logical_name") for a in facts.by_kind("store_access") if a["operation"] in ("read", "write")}
    rels["cascade_save"] = {src: [t for t in ts if t not in direct] for src, ts in rels["cascade_save"].items()}
    for a in list(facts.by_kind("store_access")):
        if a["operation"] == "read" and a.get("method") not in ("createQueryBuilder", "query"):   # a query builder loads no eager relation
            rel = rels["eager"]
        elif a["operation"] == "write" and (a.get("method") or "").lower() in ("delete", "remove", "destroy"):
            rel = rels["cascade_delete"]
        elif a["operation"] == "write" and a.get("logical_name") in rels["cascade_save"] and not (a.get("method") or "").lower().startswith(("remove", "delete", "destroy")):
            rel = rels["cascade_save"]       # an aggregate root is saved with the child rows it owns
        else:
            continue
        if a.get("logical_name") not in rel:
            continue
        seen, todo = {a["logical_name"]}, [a["logical_name"]]
        while todo:
            for t in rel.get(todo.pop(), ()):
                if t in seen:
                    continue
                seen.add(t); todo.append(t)
                attrs = {k: v for k, v in a.items() if k not in ("id", "kind", "detector", "evidence")}
                attrs.update(logical_name=t, via="orm_relation")
                facts.add("store_access", a["detector"], a["evidence"], **attrs)
