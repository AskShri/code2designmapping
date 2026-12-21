"""Where the tool may have missed routes, or shown them under the wrong path.

Two signs, each a place in the code a reviewer can check:

* A route-looking declaration that produced no entry point: an HTTP-verb decorator or annotation (`@Get('/users')`,
  `@PostMapping`, `[HttpGet]`, `@router.get("/x")`), or a verb call with a path literal (`router.get('/x', ...)`,
  `HandleFunc("/x", ...)`, `Get("/x")` in an endpoint's `Configure()`), in a file of the service, where no entry point
  was found at that line. Usually a framework or a registration style the tool does not know. Calls made by an HTTP
  client (`axios.get('/x')`, `this.http.get(...)`), front-end files and tests are left out.
* A controller class (`@RestController`, `: ControllerBase`, `@JsonController`) in a file where no route was found.
* A route prefix set from something other than a literal (`include_router(prefix=settings.x)`, `setGlobalPrefix(cfg)`,
  `MapGroup($"/api/{name}")`, a route-prefix convention), which the tool did not resolve: the paths under it may lack it.

The first two are reported as `unrecognised_route` gaps, one per file; the third as `path_gap` on each entry point it
affects (all of them for a global prefix). The tool's own "router not mounted" gap is not used: it proved wrong on
correct paths more often than right.
Like reach_gaps, this module relies only on facts and the IR, so it can be measured against earlier versions.
"""
import re
from collections import OrderedDict

VERBS = {"get": "GET", "post": "POST", "put": "PUT", "patch": "PATCH", "delete": "DELETE", "head": "HEAD", "options": "OPTIONS"}
DECORATOR_RX = re.compile(
    r"@(?:(?P<nest>Get|Post|Put|Patch|Delete|Head|Options|All)\(\s*(?:['\"`](?P<p1>[^'\"`]*)['\"`])?"
    r"|(?P<spring>Get|Post|Put|Patch|Delete|Request)Mapping\b(?:\(\s*(?:(?:value|path)\s*=\s*)?\{?\s*\"(?P<p2>[^\"]*)\")?"
    r"|(?P<pyobj>\w+)\.(?P<pyverb>get|post|put|patch|delete|route|api_route|websocket)\(\s*['\"](?P<p3>/[^'\"]*)['\"]"
    r"|Path\(\s*\"(?P<p4>[^\"]*)\""
    r"|UrlBinding\(\s*\"(?P<p5>[^\"]*)\")")
ATTRIBUTE_RX = re.compile(r"\[\s*Http(?P<verb>Get|Post|Put|Patch|Delete|Head|Options)\b(?:\(\s*\"(?P<path>[^\"]*)\")?")
CALL_RX = re.compile(
    r"(?:(?P<recv>[\w$.\]\)]+)\s*\.\s*)?(?P<fn>get|post|put|patch|delete|all|route|Get|Post|Put|Patch|Delete|GET|POST|PUT|PATCH|DELETE|"
    r"Any|ANY|Handle|HandleFunc|Methods|MapGet|MapPost|MapPut|MapPatch|MapDelete|MapMethods|Map|Verbs)\s*\(\s*['\"`](?P<path>/[^'\"`]*)['\"`]")
CLIENT_RECV = re.compile(r"(?:^|\.)(?:axios|http|https|httpClient|HttpClient|api|apiClient|client|request|req|superagent|fetch|\$http|"
                         r"ky|got|agent|instance|cy|page|browser|supertest|testClient|restTemplate|webClient|WebClient|mock\w*|nock|"
                         r"service|\w*Service|\w*Api|\w*Client)$", re.I)
FRONTEND_RX = re.compile(r"""(?:from\s+|require\(\s*)['"](?:react|react-dom|vue|@angular/core|svelte|preact|solid-js|next/router|next/navigation|react-router(?:-dom)?)['"]""")
FRONTEND_DIRS = {"frontend", "client", "web-client", "ui", "public", "static", "www", "webapp", "spa", "src-ui", "app-ui"}


def _frontend(sf):
    parts = set(sf.path.lower().split("/")[:-1])
    return bool(parts & FRONTEND_DIRS) or bool(FRONTEND_RX.search(sf.text[:20000]))


def _class_level(lines, i):
    """Is the annotation at line i (1-based) on a class rather than a method?"""
    for l in lines[i:i + 6]:
        t = l.strip()
        if not t or t.startswith(("@", "[", "//", "*", "/*")):
            continue
        return bool(re.search(r"\b(?:class|interface|record)\s+\w", t))
    return False


def _entry_lines(facts):
    lines = {}
    for f in facts.by_kind("entry_point"):
        for ev in f.get("evidence") or ():
            lines.setdefault(ev.get("path") or f.get("file"), set()).update(range(ev.get("start_line", 0), (ev.get("end_line") or ev.get("start_line", 0)) + 1))
        if f.get("handler_span") and f.get("file"):
            a, b = f["handler_span"]
            lines.setdefault(f["file"], set()).update(range(a - 3, b + 1))     # decorators sit just above the handler
    return lines


def unseen_routes(idx, facts):
    """[(file, line, method or None, path literal or '', declaration text)] for route-looking declarations at lines
    where no entry point was found."""
    covered = _entry_lines(facts)
    out = []
    for path, sf in sorted(idx.files.items()):
        if getattr(sf, "is_test", False) or sf.lang not in ("python", "javascript", "typescript", "tsx", "go", "java", "c_sharp"):
            continue
        if sf.lang in ("javascript", "typescript", "tsx") and _frontend(sf):
            continue
        seen = covered.get(path, set())
        prefix = ""                               # the class-level route prefix in force (controller annotations)
        for i, line in enumerate(sf.lines, 1):
            cm = CLASS_PREFIX_RX.search(line)
            if cm:
                prefix = next((g for g in cm.groups() if g is not None), "")
                prefix = "/" + prefix.strip("/") if prefix.strip("/") else ""
            if i in seen:
                continue
            s = line.strip()
            if not s or s.startswith(("//", "#", "*", "/*")):
                continue
            hit = None
            m = DECORATOR_RX.search(s) if "@" in s else None
            if m and s.startswith("@"):
                if m.group("nest"):
                    hit = (VERBS.get(m.group("nest").lower()), m.group("p1") or "")
                elif m.group("spring"):
                    hit = (VERBS.get(m.group("spring").lower()), m.group("p2") or "")
                elif m.group("pyverb"):
                    hit = (VERBS.get(m.group("pyverb")), m.group("p3"))
                elif m.group("p4") is not None and sf.lang == "java":
                    hit = (None, m.group("p4"))
                elif m.group("p5") is not None:
                    hit = (None, m.group("p5"))
            if hit is None and sf.lang == "c_sharp":
                m = ATTRIBUTE_RX.search(s)
                if m:
                    hit = (VERBS.get(m.group("verb").lower()), m.group("path") or "")
            if hit is None:
                m = CALL_RX.search(s)
                if m:
                    recv = (m.group("recv") or "").strip()
                    fn = m.group("fn")
                    if recv and CLIENT_RECV.search(recv.split("(")[0]):
                        continue
                    if not recv and fn not in ("Get", "Post", "Put", "Patch", "Delete", "Verbs", "HandleFunc", "Handle"):
                        continue                  # a bare get('/x') is a client helper more often than a route
                    if sf.lang == "python" and not s.startswith("@") and fn in ("get", "post", "put", "patch", "delete"):
                        continue                  # Python verb calls are clients (requests, httpx, test clients)
                    hit = (VERBS.get(fn.lower()), m.group("path"))
            if hit is not None and (s.startswith("@") or s.startswith("[")) and _class_level(sf.lines, i):
                continue                          # a class-level mapping is a prefix, not a route
            if hit is not None:
                p_ = hit[1] or ""
                if s.startswith("@") or s.startswith("["):
                    p_ = prefix + ("/" + p_.strip("/") if p_.strip("/") else "") if not p_.startswith(prefix or "\0") else p_
                out.append((path, i, hit[0], p_, s[:120]))
    return out


CLASS_PREFIX_RX = re.compile(r"^\s*@(?:Json)?Controller\(\s*['\"`]([^'\"`]*)['\"`]|^\s*@RequestMapping\(\s*(?:(?:value|path)\s*=\s*)?\{?\s*\"([^\"]*)\"\s*\}?\s*\)\s*$|^\s*\[Route\(\s*\"([^\"]*)\"\s*\)\]\s*$")
# a route prefix set from something other than a literal: (pattern, scope) where scope is "global" (every route of the
# application) or "mount" (the routes of what is mounted there, or of this file)
NON_LITERAL = r"(?![\s'\"`)])"
PREFIX_RULES = [
    (re.compile(r"\bsetGlobalPrefix\(\s*" + NON_LITERAL), "global"),
    (re.compile(r"\broutePrefix\s*:\s*" + NON_LITERAL + r"[\w$.\[]"), "global"),
    (re.compile(r"\bUsePathBase\(\s*" + NON_LITERAL), "global"),
    (re.compile(r"\bnew\s+\w*(?:Prefix|Route)\w*Convention\(\s*" + NON_LITERAL), "global"),
    (re.compile(r"\b(?:FastAPI|Flask)\([^)]*\b(?:root_path|static_url_path)\s*=\s*" + NON_LITERAL), "global"),
    (re.compile(r"\binclude_router\([^)]*\bprefix\s*=\s*" + NON_LITERAL), "mount"),
    (re.compile(r"\bAPIRouter\([^)]*\bprefix\s*=\s*" + NON_LITERAL), "mount"),
    (re.compile(r"\b(?:register_blueprint|Blueprint)\([^)]*\burl_prefix\s*=\s*" + NON_LITERAL), "mount"),
    (re.compile(r"\.use\(\s*(?:`[^`]*\$\{|[\w$.]*(?:[Pp]ath|[Pp]refix|[Bb]ase|[Rr]oot|[Uu]rl|[Aa]pi|[Rr]oute|[Mm]ount|[Vv]ersion)\w*\s*,)"), "mount"),
    (re.compile(r"\bRouter\(\s*\{[^}]*\bprefix\s*:\s*" + NON_LITERAL + r"[\w$.`]"), "mount"),
    (re.compile(r"\.(?:Group|PathPrefix|Mount)\(\s*(?:fmt\.Sprintf|[A-Za-z_][\w.]*\s*[,)+])"), "mount"),
    (re.compile(r"\bMapGroup\(\s*(?:\$\"[^\"]*\{|[A-Za-z_@][\w.]*\s*[,)+])"), "mount"),
    (re.compile(r"@RequestMapping\(\s*(?:(?:value|path)\s*=\s*)?\{?\s*\"\$\{"), "mount"),
]
PROPERTY_PREFIX_RX = re.compile(r"^\s*(?:server\.servlet\.context-path|spring\.mvc\.servlet\.path|context-path|servlet\.path)\s*[:=]\s*\S*\$\{", re.M)
CONTROLLER_RX = {
    "java": re.compile(r"^\s*@(?:RestController|Controller)\b"),
    "c_sharp": re.compile(r"\bclass\s+\w+\s*(?:<[^>]*>)?\s*:\s*(?:[\w.]+\.)?(?:ControllerBase|Controller)\b"),
    "typescript": re.compile(r"^\s*@(?:Controller|JsonController)\("),
}


def unresolved_prefixes(idx):
    """[(file, line, scope, text)] for route prefixes set from a value the tool may not have resolved."""
    out = []
    for path, sf in sorted(idx.files.items()):
        if getattr(sf, "is_test", False):
            continue
        if sf.lang in ("javascript", "typescript", "tsx") and _frontend(sf):
            continue
        for i, line in enumerate(sf.lines, 1):
            s = line.strip()
            if not s or s.startswith(("//", "#", "*", "/*")):
                continue
            for rx, scope in PREFIX_RULES:
                if rx.search(s):
                    out.append((path, i, scope, s[:120]))
                    break
    for rel in getattr(idx, "config_files", ()):
        if rel.rsplit("/", 1)[-1].startswith("application") and rel.endswith((".properties", ".yml", ".yaml")):
            try:
                import os
                text = open(os.path.join(idx.root, rel), encoding="utf-8", errors="replace").read(200000)
            except OSError:
                continue
            m = PROPERTY_PREFIX_RX.search(text)
            if m:
                out.append((rel, text.count("\n", 0, m.start()) + 1, "global", m.group(0).strip()[:120]))
    return out


def silent_controllers(idx, facts):
    """[(file, line, class-level prefix)] for controller classes in files where no entry point was found."""
    with_eps = {f.get("file") for f in facts.by_kind("entry_point")}
    out = []
    for path, sf in sorted(idx.files.items()):
        lang = "typescript" if sf.lang in ("typescript", "tsx") else sf.lang
        rx = CONTROLLER_RX.get(lang)
        if rx is None or getattr(sf, "is_test", False) or path in with_eps:
            continue
        for i, line in enumerate(sf.lines, 1):
            if rx.search(line):
                cm = CLASS_PREFIX_RX.search(line) or next((CLASS_PREFIX_RX.search(l) for l in sf.lines[max(0, i - 4):i + 3] if CLASS_PREFIX_RX.search(l)), None)
                prefix = next((g for g in cm.groups() if g is not None), "") if cm else ""
                out.append((path, i, "/" + prefix.strip("/") if prefix.strip("/") else ""))
                break
    return out




def annotate(idx, facts, ir):
    """Add `unrecognised_route` gaps (one per file) and `path_gap` on entry points whose router was not mounted."""
    found = unseen_routes(idx, facts)
    by_file = OrderedDict()
    for f, line, method, p, text in found:
        by_file.setdefault(f, []).append((line, method, p))
    for f, rows in by_file.items():
        ex = ", ".join(f"{(m or 'ANY')} {p or '(path from the class or method)'} (line {ln})" for ln, m, p in rows[:3])
        more = f" and {len(rows) - 3} more" if len(rows) > 3 else ""
        ir["gaps"].append(OrderedDict(kind="unrecognised_route", path=f, line=rows[0][0],
                                      detail=f"{len(rows)} route-like declaration(s) here produced no entry point: {ex}{more}. "
                                             "The framework or registration style may not be supported; these routes, their controls and what they reach are missing."))
    for f, line, prefix in silent_controllers(idx, facts):
        if f in by_file:
            continue                              # its route-like declarations are listed already
        ir["gaps"].append(OrderedDict(kind="unrecognised_route", path=f, line=line,
                                      detail=f"a controller class{' for ' + prefix if prefix else ''} is declared here, but no route of it was found "
                                             "(routes declared on an interface generated at build time, or a routing style the tool does not support)."))
    # entry points whose path may lack a prefix set from a value the tool could not resolve
    prefixes = unresolved_prefixes(idx)
    children = {}
    for m in facts.by_kind("router_mount"):
        ln = (m.get("evidence") or [{}])[0].get("start_line")
        if m.get("child_file"):
            children.setdefault((m.get("file"), ln), set()).add(m["child_file"])
    child_of = {}
    for m in facts.by_kind("router_mount"):
        if m.get("child_file"):
            child_of.setdefault(m.get("file"), set()).add(m["child_file"])

    def closure(files):
        out, todo = set(files), list(files)
        while todo:
            for c in child_of.get(todo.pop(), ()):
                if c not in out:
                    out.add(c); todo.append(c)
        return out
    affected = {}
    resolved = set()
    for m in facts.by_kind("router_mount"):
        if m.get("prefix"):
            resolved.add((m.get("file"), (m.get("evidence") or [{}])[0].get("start_line")))
    resolved_global = {g.get("file") for g in facts.by_kind("global_prefix") if g.get("prefix") or g.get("value")}
    mount_prefixes = {}
    for m in facts.by_kind("router_mount"):
        mount_prefixes.setdefault(m.get("file"), []).append(m.get("prefix"))
    all_resolved = {f for f, ps in mount_prefixes.items() if ps and all(ps)}
    for f, line, scope, text in prefixes:
        if (f, line) in resolved or (scope == "global" and f in resolved_global) or (scope == "mount" and f in all_resolved):
            continue                          # the tool resolved this prefix (a loop over mounts it read is resolved too)
        why = f"the route prefix set at {f}:{line} ({text}) is not a literal, so it may be missing from this path"
        if scope == "global":
            targets = None
        else:
            targets = closure(children.get((f, line), set()) or {f})
        for ep in ir["entry_points"]:
            if ep.get("provided_by"):
                continue
            if targets is None or ep["evidence"][0]["path"] in targets:
                affected.setdefault(ep["id"], why)
        ir["gaps"].append(OrderedDict(kind="unresolved", path=f, line=line,
                                      detail=f"a route prefix is set from a value that is not a literal ({text}); paths under it may lack the prefix"))
    # a router the tool reports as not mounted, in a file a mount with a prefix does point at: the mount was seen but not connected
    # to the router, so its prefix is missing (a router imported under another name, for example)
    mounted_files = {}
    for m in facts.by_kind("router_mount"):
        if m.get("child_file") and m.get("child_file") != m.get("file") and (m.get("prefix") or "").strip("/"):
            mounted_files.setdefault(m["child_file"], set()).add("/" + m["prefix"].strip("/"))
    for g in ir.get("gaps", []):
        m = UNMOUNTED_RX.match(g.get("detail", ""))
        if m and g.get("kind") == "unresolved" and m.group(2) in mounted_files:
            for ep in ir["entry_points"]:
                if ep["evidence"][0]["path"] == m.group(2) and not ep.get("provided_by") and \
                        not any((px + "/") in (ep["path"].rstrip("/") + "/") for px in mounted_files[m.group(2)]):
                    affected.setdefault(ep["id"], f"a mount points at {m.group(2)}, but the tool could not connect it to the router "
                                                  f"'{m.group(1)}' there, so the mount prefix may be missing from this path")
    for ep in ir["entry_points"]:
        if ep["id"] in affected:
            ep["path_gap"] = affected[ep["id"]]
    return ir


UNMOUNTED_RX = re.compile(r"^router '([^']+)' in (\S+) is not mounted")
