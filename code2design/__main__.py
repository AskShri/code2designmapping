"""code2design: code -> evidence-backed data-flow design.

  python -m code2design analyze <repo> [--out DIR] [--name NAME] [--include GLOB] [--exclude GLOB] [--overrides FILE] [--repo-url URL] [--sarif-review] [--force]
  python -m code2design diff <base.ir.json> <head.ir.json> [--title T]
  python -m code2design verify <ir.json> --repo <repo>
  python -m code2design export <ir.json> --format otm|sarif [--repo-url URL] [--source-root DIR] [--sarif-review] [--force]
  python -m code2design lint <ir.json>

Exit status: 0 success; 1 lint errors (or `verify` found changed evidence); 2 the command could not
run (unreadable input, wrong IR version, bad arguments, or `export`/`diff` refused a model that fails
lint or the schema); 3 `diff --fail-on-revisit` fired.
"""
import argparse, copy, json, os, re, subprocess, sys
from collections import OrderedDict
from . import __version__

MANIFEST = ".code2design-manifest.json"
FIXED_OUTPUTS = ("model.ir.json", "facts.jsonl", "report.md", "stride-table.md", "traceability-matrix.md", "lint.json", "model.otm.json", "findings.sarif",
                 "diagrams/dfd-l0.mmd", "diagrams/dfd-l1.mmd")


class CLIError(Exception):
    """A command could not run; reported as one line on stderr with exit status 2."""


def _dumps(obj):
    return json.dumps(obj, indent=2) + "\n"


def matrix_files(ir, rows, mode="flow"):
    import csv, io
    from .trace import CSV_COLUMNS, csv_rows
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=CSV_COLUMNS, lineterminator="\n")
    w.writeheader()
    for r in csv_rows(ir, rows):
        w.writerow(r)
    return OrderedDict([("traceability-matrix.json", _dumps(OrderedDict(version="1", reach_mode=mode, rows=rows))), ("traceability-matrix.csv", buf.getvalue())])


def render_outputs(idx, facts, ir, rows, repo_url=None, matrix_rows=None, mode="flow", source_root=None, include_review=False):
    """Every output file as relative path -> text, rendered in memory so a failure writes nothing."""
    from .render import View, diagram_plan
    from .export_otm import to_otm
    from .export_sarif import to_sarif
    from . import trace
    matrix_rows = matrix_rows if matrix_rows is not None else trace.matrix_rows(ir, mode)
    files = OrderedDict()
    files["facts.jsonl"] = "".join(json.dumps(f) + "\n" for f in facts.facts)
    files["model.ir.json"] = _dumps(ir)
    name = ir["provenance"]["generated_from"]
    v = View(ir)
    files["diagrams/dfd-l0.mmd"] = v.dfd(0, f"L0 context: {name}")
    files["diagrams/dfd-l1.mmd"] = v.dfd(1, f"L1 component view: {name}")
    files["diagrams/threat-model.mmd"] = v.threat_model(matrix_rows, f"Threat model: {name}")
    plan = diagram_plan(ir)
    for pid in plan["l2"]:
        p = v.procs[pid]
        files[f"diagrams/dfd-l2-{pid.split(':')[1]}.mmd"] = v.dfd(2, f"L2: {p['name']}", focus=pid)
    for ep in plan["sequence"]:
        files[f"diagrams/flow-{ep['id'].split(':')[1]}.mmd"] = v.sequence(ep)
    files["stride-table.md"] = v.stride()
    files["traceability-matrix.md"] = v.matrix(matrix_rows, mode)
    files.update(matrix_files(ir, matrix_rows, mode))
    files["report.md"] = v.report(idx, facts, rows, matrix_rows)
    files["lint.json"] = _dumps([OrderedDict(severity=s, rule=r, id=i, message=m) for s, r, i, m in rows])
    files["model.otm.json"] = _dumps(to_otm(ir, repo_url))
    files["findings.sarif"] = _dumps(to_sarif(ir, repo_url, source_root=source_root, include_review=include_review))
    return files


def _read_manifest(out):
    try:
        with open(os.path.join(out, MANIFEST), encoding="utf-8") as fh:
            m = json.load(fh)
        return [p for p in m.get("files", []) if isinstance(p, str)] if isinstance(m, dict) and m.get("tool") == "code2design" else None
    except (OSError, ValueError):
        return None


def foreign_outputs(out):
    """Fixed output names already in `out` that no previous run recorded (hand-written files)."""
    if not os.path.isdir(out) or _read_manifest(out) is not None:
        return []
    return [p for p in FIXED_OUTPUTS if os.path.exists(os.path.join(out, p))]


def write_outputs(out, idx, facts, ir, rows, repo_url=None, matrix_rows=None, mode="flow", source_root=None, include_review=False):
    """Render everything, then replace the files atomically one by one, then delete the files the
    previous run wrote (listed in its manifest) that this run did not. Files the tool did not write
    are never deleted."""
    files = render_outputs(idx, facts, ir, rows, repo_url, matrix_rows, mode, source_root, include_review)
    old = _read_manifest(out) or []
    os.makedirs(out, exist_ok=True)
    for rel, text in files.items():
        path = os.path.join(out, *rel.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".c2d-tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp, path)
    for rel in old:
        if rel not in files and not rel.startswith(("/", "..")) and ".." not in rel.split("/"):
            path = os.path.join(out, *rel.split("/"))
            if os.path.isfile(path):
                os.remove(path)
    with open(os.path.join(out, MANIFEST), "w", encoding="utf-8") as fh:
        fh.write(_dumps(OrderedDict(tool="code2design", version=__version__, files=sorted(files))))
    return files


def _git(root, *args):
    try:
        r = subprocess.run(["git", "-C", root, *args], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    return r.stdout.strip() if r.returncode == 0 else None


def repository_url(root):
    """The origin remote as a URL without credentials, or None (local paths are not URLs)."""
    url = _git(root, "config", "--get", "remote.origin.url")
    if not url:
        return None
    m = re.match(r"^(https?|ssh|git)://(?:[^@/]*@)?(.+)$", url)
    if m:
        return f"{m.group(1)}://{m.group(2)}"
    m = re.match(r"^[\w.-]+@([\w.-]+):(.+)$", url)
    return f"ssh://{m.group(1)}/{m.group(2)}" if m else None


def analyze(args):
    from .pipeline import analyze as run
    from .lint import lint
    from . import overrides as ov
    root = os.path.abspath(args.path)
    if not os.path.isdir(root):
        raise CLIError(f"{args.path} is not a directory")
    if args.overrides and not os.path.isfile(args.overrides):
        raise CLIError(f"overrides file {args.overrides} not found" if not os.path.exists(args.overrides) else f"overrides path {args.overrides} is not a file")
    out = args.out or os.path.join(root, ".code2design")
    if os.path.exists(out) and not os.path.isdir(out):
        raise CLIError(f"{out}: not a directory")
    if args.out and not args.force and foreign_outputs(out):
        raise CLIError(f"{out} already holds {', '.join(foreign_outputs(out))} that code2design did not write; pass --force to overwrite them")
    idx, facts, _cg, ir = run(root, name=args.name, include=args.include or None, exclude=args.exclude or None)
    if args.include and not idx.files:
        print(f"code2design: --include {' '.join(args.include)} matched no source files", file=sys.stderr)
        return 2
    prov = ir["provenance"]
    if "path_prefix" not in prov and _git(root, "rev-parse", "--show-prefix") is not None:
        prov["path_prefix"] = _git(root, "rev-parse", "--show-prefix")
    if "repository_url" not in prov and repository_url(root):
        prov["repository_url"] = repository_url(root)
    ov_path = args.overrides or os.path.join(root, ".code2design", "overrides.yaml")
    ov_rel = os.path.relpath(os.path.abspath(ov_path), root).replace(os.sep, "/")
    loaded, ov_gaps = ov.load(ov_path, ov_rel)
    if loaded:
        try:
            ir = ov.apply(copy.deepcopy(ir), loaded, ov_rel)
        except Exception as e:               # a backstop: an override must never crash the run
            ov_gaps.append(OrderedDict(kind="override_invalid", path=ov_rel, detail=f"overrides could not be applied ({type(e).__name__}: {' '.join(str(e).split())}); the model is shown without them"))
    ir["gaps"] = ir["gaps"] + ov_gaps
    from . import trace
    mrows = trace.matrix_rows(ir, args.matrix_reach)
    by_row = {r["row_id"]: r for r in mrows}
    for a in ir.get("assessments", []):              # a judgement on a path that has since changed is stale
        r = by_row.get(a["row_id"])
        if r is None or (a.get("path_fingerprint") and a["path_fingerprint"] != r["path_fingerprint"]):
            a["stale"] = True
            ir["gaps"].append(OrderedDict(kind="assessment_stale", detail=f"assessment of {a['agent']} x {a['asset']} ({a['status']}) was made on a path that has changed; re-assess"))
        elif not a.get("path_fingerprint") and r is not None:
            a["path_fingerprint"] = r["path_fingerprint"]
    rows = lint(ir, mrows)
    write_outputs(out, idx, facts, ir, rows, args.repo_url or prov.get("repository_url"), mrows, args.matrix_reach, source_root=root, include_review=args.sarif_review)
    errors = sum(1 for r in rows if r[0] == "error")
    warnings = sum(1 for r in rows if r[0] == "warning")
    print(f"{ir['provenance']['generated_from']}: {len(ir['processes'])} processes, {len(ir['entities'])} entities, {len(ir['stores'])} stores, {len(ir['flows'])} flows, "
          f"{len(ir['entry_points'])} entry points, {len(ir['controls'])} controls, {len(ir['weaknesses'])} weaknesses, {len(ir['gaps'])} gaps; lint: {errors} errors, {warnings} warnings -> {out}")
    return 1 if errors else 0


SINGULAR = {"processes": "process", "entities": "entity", "stores": "store", "boundaries": "boundary", "flows": "flow", "entry_points": "entry_point",
            "controls": "control", "weaknesses": "weakness", "schemas": "schema", "assets": "asset", "threat_agents": "threat_agent"}


def verify(args):
    """Re-open every evidence span and compare its content hash; report what changed or vanished."""
    from .model import span_hash
    if not os.path.isdir(args.repo):
        raise CLIError(f"{args.repo}: not a directory")
    ir = _read_json(args.ir)
    if not isinstance(ir, dict):
        raise CLIError(f"{args.ir}: not a code2design model")
    changed, missing, ok = [], [], 0
    cache = {}
    for k in SINGULAR:
        for n in ir.get(k, []):
            label = n.get("name") or (f"{n['method']} {n['path']}" if "method" in n else n["id"])
            for e in n.get("evidence", []):
                if e["path"] == ".":
                    continue
                full = os.path.join(args.repo, e["path"])
                if full not in cache:
                    cache[full] = open(full, encoding="utf-8", errors="replace").read().splitlines() if os.path.isfile(full) else None
                lines = cache[full]
                if lines is None:
                    missing.append((k, label, e["path"]))
                elif span_hash(lines[e["start_line"] - 1:e["end_line"]]) != e.get("content_hash"):
                    changed.append((k, label, f"{e['path']}:{e['start_line']}-{e['end_line']}"))
                else:
                    ok += 1
    print(f"## Evidence verification\n\n{ok} spans unchanged, {len(changed)} changed, {len(missing)} files missing.\n")
    for k, nm, where in changed[:200]:
        print(f"- changed: {SINGULAR[k]} {nm} at {where}")
    for k, nm, where in missing[:200]:
        print(f"- missing: {SINGULAR[k]} {nm} ({where})")
    return 1 if (changed or missing) else 0


def _read_json(path):
    if not os.path.exists(path):
        raise CLIError(f"{path}: no such file")
    if not os.path.isfile(path):
        raise CLIError(f"{path}: is a directory, not a JSON file")
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError) as e:
        raise CLIError(f"{path}: not readable as JSON ({' '.join(str(e).split())[:120]})")


def _load_ir(path):
    from . import IR_VERSION, READABLE_IR_VERSIONS
    ir = _read_json(path)
    if not isinstance(ir, dict) or ir.get("version") not in READABLE_IR_VERSIONS:
        raise CLIError(f"{path} is IR version {ir.get('version') if isinstance(ir, dict) else '?'}; this tool reads IR {IR_VERSION}. Re-run analyze.")
    return ir


def _require_valid(ir, path, what, force=False):
    """`export` reads a model lint accepts; schema violations and structural errors stop it."""
    from .lint import lint
    try:
        rows = lint(ir)
    except Exception as e:
        rows = [("error", "lint-failed", "-", f"{type(e).__name__}: {e}")]
    errors = [r for r in rows if r[0] == "error"]
    if errors and not force:
        for s_, r, i, m in errors[:10]:
            print(f"{s_:8} {r:28} {i:18} {m}", file=sys.stderr)
        raise CLIError(f"{path} has {len(errors)} lint error(s); {what} refused" + (" (use --force to export anyway)" if what == "export" else ""))


def main(argv=None):
    ap = argparse.ArgumentParser(prog="code2design", description="Code to evidence-backed data-flow design (DFD, STRIDE, OTM, SARIF).")
    ap.add_argument("--version", action="version", version=f"code2design {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("analyze", help="analyze a repository and write the model and its views")
    a.add_argument("path"); a.add_argument("--out"); a.add_argument("--name"); a.add_argument("--include", action="append"); a.add_argument("--exclude", action="append")
    a.add_argument("--overrides"); a.add_argument("--repo-url")
    a.add_argument("--sarif-review", action="store_true", help="also export review prompts (unauthenticated entry points) to findings.sarif as kind=review results")
    a.add_argument("--force", action="store_true", help="overwrite report.md, model.ir.json and other fixed output names in --out that code2design did not write")
    a.add_argument("--matrix-reach", choices=["flow", "any"], default="flow", help="traceability path tracing: follow flow direction (default) or walk flows both ways")
    v = sub.add_parser("verify", help="check that every evidence span still matches the code")
    v.add_argument("ir"); v.add_argument("--repo", required=True)
    x = sub.add_parser("export", help="export a model as OTM or SARIF")
    x.add_argument("ir"); x.add_argument("--format", default="otm", choices=["otm", "sarif"]); x.add_argument("--repo-url")
    x.add_argument("--source-root", help="source checkout the model was built from, to compute GitHub's primaryLocationLineHash")
    x.add_argument("--sarif-review", action="store_true", help="include review prompts as kind=review results")
    x.add_argument("--force", action="store_true", help="export even when lint reports errors")
    d = sub.add_parser("diff", help="design delta between two models (Markdown, for a pull request)")
    d.add_argument("base"); d.add_argument("head"); d.add_argument("--title", default="Design delta"); d.add_argument("--fail-on-revisit", action="store_true", help="exit 3 when a threat-model revisit trigger fires")
    l = sub.add_parser("lint", help="lint a model")
    l.add_argument("ir")
    args = ap.parse_args(argv)
    try:
        return _dispatch(args)
    except CLIError as e:
        print(f"code2design: {e}", file=sys.stderr)
        return 2
    except OSError as e:
        print(f"code2design: {e.filename or ''}: {e.strerror or e}", file=sys.stderr)
        return 2


def _dispatch(args):
    if args.cmd == "analyze":
        return analyze(args)
    if args.cmd == "diff":
        from .diff import markdown, revisit_triggers
        base, head = _load_ir(args.base), _load_ir(args.head)
        from .lint import schema_errors
        for ir_, path in ((base, args.base), (head, args.head)):
            bad = schema_errors(ir_)
            if bad:
                for where, msg in bad[:10]:
                    print(f"{where}: {msg}", file=sys.stderr)
                raise CLIError(f"{path} does not match the IR schema; diff refused")
        print(markdown(base, head, args.title), end="")
        return 3 if args.fail_on_revisit and any(revisit_triggers(base, head).values()) else 0
    if args.cmd == "verify":
        return verify(args)
    if args.cmd == "export":
        ir = _load_ir(args.ir)
        _require_valid(ir, args.ir, "export", args.force)
        if args.source_root and not os.path.isdir(args.source_root):
            raise CLIError(f"{args.source_root}: not a directory")
        try:
            if args.format == "otm":
                from .export_otm import to_otm
                print(json.dumps(to_otm(ir, args.repo_url), indent=2))
            else:
                from .export_sarif import to_sarif
                print(json.dumps(to_sarif(ir, args.repo_url, source_root=args.source_root, include_review=args.sarif_review), indent=2))
        except (KeyError, IndexError, TypeError, ValueError, AttributeError) as e:      # only reachable with --force
            raise CLIError(f"{args.ir} cannot be exported: {type(e).__name__} {e}")
        return 0
    if args.cmd == "lint":
        from .lint import lint
        rows = lint(_load_ir(args.ir))
        for s, r, i, m in rows:
            print(f"{s:8} {r:32} {i:18} {m}")
        return 1 if any(s == "error" for s, *_ in rows) else 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
