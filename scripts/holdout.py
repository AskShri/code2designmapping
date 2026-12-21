"""Score the tool on the hold-out applications (evaluation/holdout): ground truth written by independent readers
before the tool was ever run on them.

    python3 scripts/holdout.py [out.json] [-v] [--set holdout2] [--code DIR]

--set names the directory under evaluation/ (default: holdout). --code scores another checkout of the tool,
for example a frozen release, with this checkout's scorer and ground truth.
"""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _opt(name, default=None):
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv and sys.argv.index(name) + 1 < len(sys.argv) else default


CODE = os.path.abspath(_opt("--code", ROOT))
sys.path.insert(0, CODE)
sys.path.insert(1, os.path.join(ROOT, "scripts"))
from code2design.pipeline import analyze   # noqa: E402
import evaluate                             # noqa: E402

KEYS = ["entry_points", "infrastructure", "authenticated", "stores", "entities", "edges"]


def main():
    hold = os.path.join(ROOT, "evaluation", _opt("--set", "holdout"))
    out = {}
    for s in json.load(open(os.path.join(hold, "samples.json"))):
        if not os.path.isdir(s["path"]):
            print("missing", s["path"])
            continue
        gt = json.load(open(os.path.join(hold, s["name"] + ".json")))
        out[s["name"]] = evaluate.score_ground_truth(analyze(s["path"], name=s["name"])[3], gt)
    print(" | ".join(["sample"] + KEYS))
    for n, res in out.items():
        print(" | ".join([n] + [f"{res[k]['precision']}/{res[k]['recall']}" if k in res else "-" for k in KEYS]))
        if "-v" in sys.argv:
            for k in KEYS:
                if k in res and (res[k].get("missed") or res[k].get("spurious")):
                    print("    ", k, "MISSED", str(res[k].get("missed"))[:700], "EXTRA", str(res[k].get("spurious"))[:700])
    for k in KEYS:
        ps = [r[k]["precision"] for r in out.values() if k in r and r[k]["precision"] is not None]
        rs = [r[k]["recall"] for r in out.values() if k in r and r[k]["recall"] is not None]
        print(k, "mean precision", round(sum(ps) / len(ps), 2) if ps else None, "mean recall", round(sum(rs) / len(rs), 2) if rs else None)
    vals = {_opt("--set"), _opt("--code")}
    args = [a for a in sys.argv[1:] if not a.startswith("-") and a not in vals]
    if args:
        json.dump(out, open(args[0], "w"), default=str, indent=1)


if __name__ == "__main__":
    main()
