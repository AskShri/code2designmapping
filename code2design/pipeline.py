"""The pipeline as one function, used by the CLI, the evaluation harness and the tests."""
import re
from .index import RepoIndex
from .callgraph import ClassIndex, CallGraph
from .model import FactStore
from .detectors import ALL
from .synth import Synth
from . import reach_gaps, route_gaps


def analyze(root, name=None, include=None, exclude=None):
    """-> (index, facts, call graph, IR dict). Deterministic for a given tree."""
    idx = RepoIndex(root, include=include, exclude=exclude)
    idx.classes = ClassIndex(idx)
    facts = FactStore()
    for det in ALL:
        det(idx, facts)
    _expand_relations(facts)
    _expand_signals(idx, facts)
    edges = [(f["file"], f["line"], f["target_file"], f["target_symbol"]) for f in facts.by_kind("call_edge")]
    cg = CallGraph(idx, idx.classes, extra_edges=edges)
    idx.callgraph = cg
    synth = Synth(idx, facts, cg, name=name, scope={"include": include, "exclude": exclude})
    ir = reach_gaps.annotate(synth, synth.build())
    route_gaps.annotate(idx, facts, ir)
    return idx, facts, cg, ir


_SIGNAL_RX = re.compile(r"^@receiver\(\s*\[?\s*((?:(?:pre|post)_(?:save|delete)\s*,?\s*)+)\]?\s*,\s*sender\s*=\s*([\w.]+)\s*[,)]", re.M)


def _expand_signals(idx, facts):
    """Django model signals: what a @receiver(post_save, sender=User) function reads or writes happens on every
    save of a User, so each write of the sender carries the receiver's own store accesses."""
    hooks = {}                              # sender model -> [(kind, file, first line, last line)]
    for path, sf in idx.files.items():
        if not path.endswith(".py") or "@receiver(" not in sf.text:
            continue
        lines = sf.text.split("\n")
        for m in _SIGNAL_RX.finditer(sf.text):
            start = sf.text.count("\n", 0, m.start()) + 1
            i = start
            while i < len(lines) and not re.match(r"(?:async\s+)?def\s", lines[i]):
                i += 1
            end, depth = i, 0
            while end < len(lines):                 # the signature may span lines: def f(\n    a, b\n):
                depth += lines[end].count("(") - lines[end].count(")")
                end += 1
                if depth <= 0:
                    break
            while end < len(lines) and (not lines[end].strip() or lines[end][:1] in " \t"):
                end += 1
            kinds = {"delete" if "delete" in k else "save" for k in re.findall(r"\w+", m.group(1))}
            for k in sorted(kinds):
                hooks.setdefault(m.group(2).split(".")[-1], []).append((k, path, i + 1, end))
    if not hooks:
        return
    accesses = list(facts.by_kind("store_access"))
    for a in accesses:                      # facts name the table; the signal names the model class
        ev = a["evidence"][0] if a.get("evidence") else None
        if a["operation"] != "model_definition" or not ev or ev["path"] not in idx.files:
            continue
        lines = idx.files[ev["path"]].text.split("\n")
        for j in range(min(ev["start_line"], len(lines)) - 1, -1, -1):
            cm = re.match(r"class\s+(\w+)", lines[j])
            if cm:
                if cm.group(1) in hooks and a.get("logical_name") and a["logical_name"] != cm.group(1):
                    hooks.setdefault(a["logical_name"], []).extend(hooks[cm.group(1)])
                break
    for a in accesses:
        name = a.get("logical_name")
        if a["operation"] != "write" or name not in hooks or a.get("via"):
            continue
        last = (a.get("method") or "").split(".")[-1].lower()
        deleting = last in ("delete", "remove", "destroy")
        # save signals fire on save() and the manager calls built on it, not on queryset update() or the bulk calls
        saving = last in ("save", "create", "get_or_create", "update_or_create") or last.startswith("create_")
        for kind, path, lo, hi in hooks[name]:
            if not (deleting if kind == "delete" else saving):
                continue
            for b in accesses:
                ev = b["evidence"][0] if b.get("evidence") else None
                if not ev or ev["path"] != path or not lo <= ev["start_line"] <= hi or b["operation"] not in ("read", "write") or b.get("logical_name") in (None, name):
                    continue
                attrs = {k: v for k, v in a.items() if k not in ("id", "kind", "detector", "evidence")}
                attrs.update(logical_name=b["logical_name"], operation=b["operation"], technology=b.get("technology", a.get("technology")), via="signal")
                facts.add("store_access", a["detector"], a["evidence"], **attrs)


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
