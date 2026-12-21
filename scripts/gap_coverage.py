"""How well the tool says where its reach is incomplete.

For every application with ground truth, an edge the readers list from an entry point the tool found, but which the
tool does not draw, is a missed edge. The tool covers it when that entry point carries `reach_gaps` (calls on its
path the tool could not follow). Entry points whose edges are all drawn are complete; a flag on one of them is a
false alarm.

    python3 scripts/gap_coverage.py [--set holdout|holdout2|holdout3|ground-truth] [--code DIR] [--weak] [-v] [out.json]

Without --weak only the firm signs count (handler not found, unfollowed calls, unrecognised accesses, unnamed tables);
--weak also counts unclear calls and entry points that reach nothing.

--set ground-truth scores the tuned samples of evaluation/samples.json that have ground truth. --code scores another
checkout of the tool, with this checkout's ground truth.
"""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _opt(name, default=None):
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv and sys.argv.index(name) + 1 < len(sys.argv) else default


CODE = os.path.abspath(_opt("--code", ROOT))
WEAK = "--weak" in sys.argv        # also count the weak signs (unclear calls, entry points that reach nothing)
sys.path.insert(0, CODE)
sys.path.insert(1, os.path.join(ROOT, "scripts"))
from code2design.pipeline import analyze   # noqa: E402
import evaluate                             # noqa: E402

if CODE != ROOT:
    # another checkout (a frozen release): run this checkout's reach-gap pass on top of it, to measure what the pass
    # would have reported at that release's first contact with an application
    import importlib.util
    import code2design.synth as _synth
    _spec = importlib.util.spec_from_file_location("c2d_reach_gaps", os.path.join(ROOT, "code2design", "reach_gaps.py"))
    _rg = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(_rg)
    _orig_build = _synth.Synth.build

    def _build(self):
        ir = _orig_build(self)
        if not any("reach_gaps" in e for e in ir["entry_points"]):
            _rg.annotate(self, ir)
        return ir
    _synth.Synth.build = _build


def samples(which):
    if which == "ground-truth":
        for s in json.load(open(os.path.join(ROOT, "evaluation", "samples.json"))):
            p = os.path.join(ROOT, "evaluation", "ground-truth", s["name"] + ".json")
            if os.path.exists(p):
                yield s["name"], s["path"], json.load(open(p))
        return
    d = os.path.join(ROOT, "evaluation", which)
    for s in json.load(open(os.path.join(d, "samples.json"))):
        yield s["name"], s["path"], json.load(open(os.path.join(d, s["name"] + ".json")))


def coverage(ir, gt):
    view = evaluate.edge_view(ir)
    truth = {}
    for a, b in gt.get("edges", []):
        truth.setdefault(evaluate.norm_ep(a), []).append(b)
    found = {lab: truth.get(lab, []) for lab in view}          # entry points the tool found (missed ones are not scored here)
    missed, covered, complete, alarms, flagged = [], [], 0, [], 0
    for lab, (ep, preds) in sorted(view.items()):
        gaps = [g for g in ep.get("reach_gaps") or [] if WEAK or g.get("kind") not in ("reaches_nothing", "unclear_call")]
        flagged += bool(gaps)
        miss = [t for t in found[lab] if not any(evaluate.target_match(p, t) for p in preds)]
        if lab not in truth and lab not in {evaluate.norm_ep(x) for x in gt.get("entry_points", [])}:
            continue                                            # an entry point the readers do not list: not scored
        if miss:
            missed += [(lab, t) for t in miss]
            if gaps:
                covered += [(lab, t) for t in miss]
        else:
            complete += 1
            if gaps:
                alarms.append(lab)
    return dict(missed=len(missed), covered=len(covered), complete=complete, false_alarms=len(alarms), flagged=flagged,
                entry_points=len(view), uncovered=[f"{a} -> {b}" for a, b in missed if (a, b) not in covered], alarm_eps=alarms)


def main():
    which = _opt("--set", "holdout")
    verbose = "-v" in sys.argv
    out, tot = {}, dict(missed=0, covered=0, complete=0, false_alarms=0, flagged=0, entry_points=0)
    print("sample | missed edges | covered | complete eps | false alarms | flagged eps")
    for name, path, gt in samples(which):
        idx, facts, cg, ir = analyze(path, name=name)
        r = coverage(ir, gt)
        out[name] = r
        for k in tot:
            tot[k] += r[k]
        print(f"{name} | {r['missed']} | {r['covered']} | {r['complete']} | {r['false_alarms']} | {r['flagged']}/{r['entry_points']}")
        if verbose:
            if r["uncovered"]:
                print("     uncovered:", r["uncovered"][:12])
            if r["alarm_eps"]:
                print("     false alarms:", r["alarm_eps"][:12])
    cov = tot["covered"] / tot["missed"] if tot["missed"] else None
    fa = tot["false_alarms"] / tot["complete"] if tot["complete"] else None
    print(f"total | {tot['missed']} | {tot['covered']} | {tot['complete']} | {tot['false_alarms']} | {tot['flagged']}/{tot['entry_points']}")
    print(f"missed-edge coverage {cov if cov is None else round(cov, 2)}; false-alarm rate {fa if fa is None else round(fa, 2)}")
    pos = [a for a in sys.argv[1:] if not a.startswith("-") and a not in (which, _opt("--code", ""))]
    if pos:
        json.dump(dict(totals=tot, coverage=cov, false_alarm_rate=fa, samples=out), open(pos[0], "w"), indent=1)


if __name__ == "__main__":
    main()
