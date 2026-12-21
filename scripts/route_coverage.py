"""How well the tool says where it may have missed routes, or shown them under the wrong path.

For every application with ground truth, an entry point the readers list that the tool does not report is a missed
route. It is covered when the tool flagged a route-like declaration whose path matches the end of the missed route's
path (method compatible), or reported the same route under a shorter path with a `path_gap`. Flags that match no
missed route are noise.

    python3 scripts/route_coverage.py [--set holdout|holdout2|holdout3|holdout4|ground-truth] [--code DIR] [-v] [out.json]

--code scores another checkout of the tool; this checkout's route-gap pass is run on top of it.
"""
import importlib.util
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _opt(name, default=None):
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv and sys.argv.index(name) + 1 < len(sys.argv) else default


CODE = os.path.abspath(_opt("--code", ROOT))
sys.path.insert(0, CODE)
sys.path.insert(1, os.path.join(ROOT, "scripts"))
from code2design.pipeline import analyze   # noqa: E402
import evaluate                             # noqa: E402
import gap_coverage                         # noqa: E402

_spec = importlib.util.spec_from_file_location("c2d_route_gaps", os.path.join(ROOT, "code2design", "route_gaps.py"))
route_gaps = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(route_gaps)


def _segs(p):
    p = evaluate.norm_ep("X " + (p or "/")).split(" ", 1)[1]
    return [x for x in p.strip("/").split("/") if x]


def _suffix(short, long_):
    a, b = _segs(short), _segs(long_)
    return bool(a) and len(a) <= len(b) and b[len(b) - len(a):] == a


def coverage(idx, facts, ir, gt):
    if not any(g.get("kind") == "unrecognised_route" for g in ir.get("gaps", [])) and not any("path_gap" in e for e in ir["entry_points"]):
        route_gaps.annotate(idx, facts, ir)
    flags = route_gaps.unseen_routes(idx, facts)
    ctrls = route_gaps.silent_controllers(idx, facts)
    pred = {evaluate._ep_label(e): e for e in ir["entry_points"]}
    truth = [evaluate.norm_ep(x) for x in gt.get("entry_points", []) + gt.get("infrastructure", [])]
    missed = [t for t in truth if t not in pred]
    covered, used = [], set()
    for t in missed:
        meth, path = t.split(" ", 1)
        hit = False
        for k, (_f, _ln, m, p, _txt) in enumerate(flags):
            if p and (m is None or m == meth or meth in ("ANY",)) and _suffix(p, path):
                hit = True; used.add(k)
        for _f, _ln, prefix in ctrls:          # a controller with no route found: covers routes under its class prefix
            if prefix and ("/" + "/".join(_segs(prefix)) + "/") in ("/" + "/".join(_segs(path)) + "/"):
                hit = True
        for lab, e in pred.items():
            if e.get("path_gap"):
                pm, pp = lab.split(" ", 1)
                if pm == meth and pp != path and _suffix(pp, path):
                    hit = True
        if hit:
            covered.append(t)
    gapped_correct = [lab for lab, e in pred.items() if e.get("path_gap") and lab in truth]
    return dict(missed=len(missed), covered=len(covered), flags=len(flags) + len(ctrls), flags_matching=len(used),
                app_flagged=bool(missed) and bool(flags or ctrls or any(e.get("path_gap") for e in ir["entry_points"])),
                path_gaps=sum(1 for e in ir["entry_points"] if e.get("path_gap")), path_gaps_on_correct=len(gapped_correct),
                uncovered=[t for t in missed if t not in covered], noise=[f"{f}:{ln} {m} {p}" for k, (f, ln, m, p, _t) in enumerate(flags) if k not in used])


def main():
    which = _opt("--set", "holdout")
    verbose = "-v" in sys.argv
    tot = dict(missed=0, covered=0, flags=0, flags_matching=0, path_gaps=0, path_gaps_on_correct=0, apps_missing=0, apps_flagged=0)
    out = {}
    print("sample | missed routes | covered | route flags (matching) | path_gaps (on correct routes)")
    for name, path, gt in gap_coverage.samples(which):
        idx, facts, cg, ir = analyze(path, name=name)
        r = coverage(idx, facts, ir, gt)
        out[name] = r
        for k in ("missed", "covered", "flags", "flags_matching", "path_gaps", "path_gaps_on_correct"):
            tot[k] += r[k]
        tot["apps_missing"] += bool(r["missed"])
        tot["apps_flagged"] += r["app_flagged"]
        print(f"{name} | {r['missed']} | {r['covered']} | {r['flags']} ({r['flags_matching']}) | {r['path_gaps']} ({r['path_gaps_on_correct']})")
        if verbose:
            if r["uncovered"]:
                print("     uncovered:", r["uncovered"][:10])
            if r["noise"]:
                print("     unmatched flags:", r["noise"][:10])
    cov = tot["covered"] / tot["missed"] if tot["missed"] else None
    print(f"total | {tot['missed']} | {tot['covered']} | {tot['flags']} ({tot['flags_matching']}) | {tot['path_gaps']} ({tot['path_gaps_on_correct']})")
    print(f"missed-route coverage {cov if cov is None else round(cov, 2)}; applications with missed routes that carry a route sign: {tot['apps_flagged']} of {tot['apps_missing']}")
    pos = [a for a in sys.argv[1:] if not a.startswith("-") and a not in (which, _opt("--code", ""))]
    if pos:
        json.dump(dict(totals=tot, coverage=cov, samples=out), open(pos[0], "w"), indent=1)


if __name__ == "__main__":
    main()
