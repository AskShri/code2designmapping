"""Provided routes: HTTP routes whose handler is framework or library code and that exist because the
application enabled them (a mapping call, a URL include, a file the framework maps to a URL).
Each one is an entry point with `provided_by` set and no application handler. Routes that only serve
documentation, health or metadata are infrastructure; admin sites and API roots are regular entry points."""
import re
from ..model import evidence

DET = "provided"

TEST_PATH_RX = re.compile(r"(^|/)(tests?|__tests__|spec|e2e)/|\.(test|spec)\.[jt]sx?$|Tests?\.cs$|(^|/)test_[^/]*\.py$|_test\.py$|\.Tests?/", re.I)
# A registration inside a branch on the environment exists only in some deployments.
DEV_COND_RX = re.compile(r"\bif\s*\(\s*!?\s*[\w.]*(IsDevelopment|IsProduction|IsEnvironment|NODE_ENV|isDev\w*|isProd\w*)", re.I)

# (language, regex, [(method, path template, infrastructure)], provider). {0} is the first captured path,
# {0|default} uses the default when the argument is absent. The receiver is group "recv".
RULES = [
    ("c_sharp", r"(?P<recv>\w+)\s*\.\s*MapHealthChecks\(\s*\"([^\"]+)\"", [("ANY", "{0}", True)], "Microsoft.AspNetCore.Diagnostics.HealthChecks"),   # endpoints.Map: every method
    ("c_sharp", r"(?P<recv>\w+)\s*\.\s*MapOpenApi\(\s*(?:\"([^\"]+)\")?\s*\)", [("GET", "{0|/openapi/v1.json}", True)], "Microsoft.AspNetCore.OpenApi"),     # AddOpenApi() names its document "v1"
    ("c_sharp", r"(?P<recv>\w+)\s*\.\s*MapScalarApiReference\(\s*(?:\"([^\"]+)\")?", [("GET", "{0|/scalar}", True), ("GET", "{0|/scalar}/{documentName}", True)], "Scalar.AspNetCore"),
    ("typescript", r"(?P<recv>\w+)\s*\.\s*setup\(\s*['\"`]([^'\"`$]+)['\"`]", [("GET", "{0}", True), ("GET", "{0}-json", True)], "@nestjs/swagger"),
]


def _major(idx, pkg):
    """Major version of an npm dependency in the root package.json, or 0 when unknown."""
    import json, os
    try:
        with open(os.path.join(idx.root, "package.json"), encoding="utf-8") as fh:
            d = json.load(fh)
    except (OSError, ValueError):
        return 0
    v = {**d.get("devDependencies", {}), **d.get("dependencies", {})}.get(pkg, "")
    m = re.search(r"(\d+)", v if isinstance(v, str) else "")
    return int(m.group(1)) if m else 0


def _mask_comments(text, lang):
    """Comments replaced by spaces (newlines kept), so offsets and line numbers stay valid."""
    if lang == "go":
        rx = re.compile(r"(\"(?:\\.|[^\"\\\n])*\"|`[^`]*`)|//[^\n]*|/\*[\s\S]*?\*/")
    elif lang == "python":
        rx = re.compile(r"(\"\"\"[\s\S]*?\"\"\"|'''[\s\S]*?'''|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*')|#[^\n]*")
    else:
        rx = re.compile(r"(\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`)|//[^\n]*|/\*[\s\S]*?\*/")
    return rx.sub(lambda m: m.group(1) if m.group(1) else re.sub(r"[^\n]", " ", m.group(0)), text)


def _fill(tpl, m):
    def rep(mm):
        group, bar, default = mm.group(1).partition("|")
        if not group.isdigit():
            return "{" + mm.group(1) + "}"
        v = m.group(int(group) + 2) if m.re.groups >= int(group) + 2 else None
        return v if v else default
    return re.sub(r"\{([^{}]+?(?:\{[^{}]*\}[^{}]*)?)\}", rep, tpl)


def _conditional(text, offset):
    """True when the registration sits inside an `if` on the environment (the nearest enclosing open brace,
    or the statement right after a brace-less `if`)."""
    head = text[:offset]
    depth, i = 0, len(head) - 1
    while i >= 0:
        ch = head[i]
        if ch == "}":
            depth += 1
        elif ch == "{":
            if depth == 0:
                return bool(DEV_COND_RX.search(head[max(0, i - 200):i]))
            depth -= 1
        elif ch == ";" and depth == 0:
            return bool(DEV_COND_RX.search(head[i + 1:]))
        i -= 1
    return bool(DEV_COND_RX.search(head))


def _router(facts, sf, made):
    if sf.path not in made:
        facts.add("router", DET, evidence(sf, 1, None, DET), file=sf.path, local="<provided>", own_prefix="", root=True, no_global_prefix=True)
        made.add(sf.path)


def _add(facts, sf, line, method, path, infra, provider, made, controls=(), conditional=False):
    _router(facts, sf, made)
    path = "/" + path.strip("/") if path.strip("/") else "/"
    attrs = dict(route_controls=list(controls), handler_scope="provided", provided_by=provider, infrastructure=infra)
    if conditional:
        attrs["conditional"] = True
    facts.add("entry_point", DET, evidence(sf, line, None, DET), file=sf.path, protocol="http", method=method, path=path, router="<provided>", **attrs)


def _groups(text):
    """var g = app.MapGroup("/api") -> {g: "/api"} (nested groups joined); a group with a computed prefix maps to None."""
    out = {}
    for m in re.finditer(r"\b(?:var|RouteGroupBuilder)\s+(\w+)\s*=\s*(\w+)\s*\.\s*MapGroup\(\s*(?:\"([^\"]*)\")?", text):
        parent = out.get(m.group(2), "") if m.group(2) in out else ""
        out[m.group(1)] = None if m.group(3) is None or parent is None else parent.rstrip("/") + "/" + m.group(3).strip("/")
    return out


def _nest_global(text):
    m = re.search(r"\.setGlobalPrefix\(\s*['\"`]([^'\"`]+)['\"`]", text)
    return m.group(1).strip("/") if m else ""


def _django(idx, facts, made):
    roots = {r["file"] for r in facts.by_kind("router") if r.get("root") and r.get("detector") != DET}
    py = {f.path: f for f in idx.files.values() if f.lang == "python"}
    for sf in sorted((f for p, f in py.items() if p.endswith("urls.py") and p in roots), key=lambda f: f.path):
        text = _mask_comments(sf.text, "python")
        # only direct urlpatterns entries: an admin site nested in an include([...]) list has a prefix we do not join
        for m in re.finditer(r"(?:url|re_path|path)\(\s*r?['\"]\^?([^'\"$]*)\$?['\"]\s*,\s*admin\.site\.urls", text):
            if re.search(r"include\(\s*\[[^\]]*$", text[:m.start()]):
                continue
            line = sf.line_of_offset(m.start())
            pre = "/" + m.group(1).strip("/")
            # the admin index and every model page require a staff session; the login page is public
            cid = facts.add("control", DET, evidence(sf, line, None, DET), file=sf.path, control_kind="authn", name="django admin staff session", scope="route")
            _add(facts, sf, line, "ANY", pre, False, "django.contrib.admin", made, [cid])
            _add(facts, sf, line, "ANY", pre + "/login", False, "django.contrib.admin", made)
        seen = set()
        for m in re.finditer(r"(?:url|re_path|path)\(\s*r?['\"]\^?([^'\"$]*)\$?['\"]\s*,\s*include\(\s*(?:['\"]([\w.]+)['\"]|(\w+)\.urls)", text):
            pre = "/" + m.group(1).strip("/")
            if m.group(2):
                mod = m.group(2).replace(".", "/") + ".py"
                tf = next((f for p, f in sorted(py.items()) if p == mod or p.endswith("/" + mod)), None)
                has_root = tf is not None and bool(re.search(r"\bDefaultRouter\(", _mask_comments(tf.text, "python"))) \
                    and bool(re.search(r"router\.urls", _mask_comments(tf.text, "python")))
            else:
                has_root = bool(re.search(r"\b" + re.escape(m.group(3)) + r"\s*=\s*(?:routers\.)?DefaultRouter\(", text))
            if has_root and pre not in seen:
                seen.add(pre)
                _add(facts, sf, sf.line_of_offset(m.start()), "GET", pre, False, "djangorestframework DefaultRouter", made)


def _go_debug(idx, facts, made):
    """Go: a blank import of net/http/pprof or expvar registers debug handlers on http.DefaultServeMux; they are
    served when the program listens with the default mux (`http.ListenAndServe(addr, nil)`). gin-contrib/pprof
    and chi's Profiler mount the same handlers on the router."""
    gos = [sf for sf in sorted(idx.files.values(), key=lambda f: f.path) if sf.lang == "go" and not TEST_PATH_RX.search(sf.path) and not sf.path.endswith("_test.go")]
    default_mux = any(re.search(r"\bListenAndServe(?:TLS)?\([^\n]*,\s*nil\s*\)|\bHandler\s*:\s*nil\b|http\.Serve\([^\n]*,\s*nil\s*\)", _mask_comments(sf.text, "go")) for sf in gos)
    for sf in gos:
        text = _mask_comments(sf.text, "go")
        for rx, path, provider, needs_default in (
                (r"_\s+\"net/http/pprof\"", "/debug/pprof/*", "net/http/pprof", True),
                (r"_\s+\"expvar\"", "/debug/vars", "expvar", True),
                (r"\bpprof\.Register\(", "/debug/pprof/*", "gin-contrib/pprof", False),
                (r"\bmiddleware\.Profiler\(\)", None, "chi middleware.Profiler", False)):
            m = re.search(rx, text)
            if not m or (needs_default and not default_mux):
                continue
            if path is None:
                pm = re.search(r"\.Mount\(\s*\"([^\"]+)\"\s*,\s*middleware\.Profiler\(\)", text)
                if not pm:
                    continue
                path = pm.group(1).rstrip("/") + "/*"
            _add(facts, sf, sf.line_of_offset(m.start()), "ANY" if path.endswith("*") else "GET", path, False, provider, made)


def _fastapi_docs(idx, facts, made):
    """FastAPI serves the OpenAPI document, Swagger UI and ReDoc unless their URL arguments are None."""
    consts = {}
    def const(name):
        if name not in consts:
            consts[name] = None
            for f in idx.files.values():
                m = re.search(r"^\s*" + re.escape(name) + r"\s*(?::\s*[\w\[\], |.]+)?\s*=\s*['\"]([^'\"]*)['\"]", f.text, re.M) if f.lang == "python" else None
                if m:
                    consts[name] = m.group(1); break
        return consts[name]
    def value(args, key, default):
        m = re.search(r"\b" + key + r"\s*=\s*(None\b|f?['\"][^'\"]*['\"]|[\w.]+)", args)
        if not m:
            return default
        v = m.group(1)
        if v == "None":
            return None
        if v[0] in "'\"" or v[:2] in ("f'", 'f"'):
            lit = v.lstrip("f")[1:-1]
            out = re.sub(r"\{([\w.]+)\}", lambda mm: const(mm.group(1).split(".")[-1]) or "\0", lit)
            return None if "\0" in out else out
        return const(v.split(".")[-1])
    for sf in sorted((f for f in idx.files.values() if f.lang == "python" and not TEST_PATH_RX.search(f.path)), key=lambda f: f.path):
        text = _mask_comments(sf.text, "python")
        for m in re.finditer(r"=\s*FastAPI\(", text):
            depth, i = 0, m.end() - 1
            while i < len(text):
                depth += {"(": 1, ")": -1}.get(text[i], 0)
                if depth == 0:
                    break
                i += 1
            args = text[m.end():i]
            line = sf.line_of_offset(m.start())
            spec = value(args, "openapi_url", "/openapi.json")
            if not spec:
                continue                 # no schema document: FastAPI serves no docs pages either (or the URL is computed)
            _add(facts, sf, line, "GET", spec, True, "fastapi", made)
            docs, redoc = value(args, "docs_url", "/docs"), value(args, "redoc_url", "/redoc")
            if docs:
                _add(facts, sf, line, "GET", docs, True, "fastapi", made)
                _add(facts, sf, line, "GET", docs.rstrip("/") + "/oauth2-redirect", True, "fastapi", made)
            if redoc:
                _add(facts, sf, line, "GET", redoc, True, "fastapi", made)


def _flask_static(idx, facts, made):
    """Flask serves <app dir>/static at /static/<path> when that folder exists (or static_folder names another)."""
    import os
    for sf in sorted((f for f in idx.files.values() if f.lang == "python" and not TEST_PATH_RX.search(f.path)), key=lambda f: f.path):
        text = _mask_comments(sf.text, "python")
        m = re.search(r"=\s*Flask\(([^)]*)\)", text)
        if not m or "static_folder=None" in m.group(1).replace(" ", ""):
            continue
        fm = re.search(r"static_folder\s*=\s*['\"]([^'\"]+)", m.group(1))
        um = re.search(r"static_url_path\s*=\s*['\"]([^'\"]*)", m.group(1))
        folder = fm.group(1) if fm else "static"
        if not os.path.isdir(os.path.join(idx.root, os.path.dirname(sf.path), folder)):
            continue
        url = um.group(1) if um else "/" + os.path.basename(folder.rstrip("/"))
        _add(facts, sf, sf.line_of_offset(m.start()), "GET", url.rstrip("/") + "/*", False, "flask static folder", made)


def _next_meta(idx, facts, made):
    """Next.js app router metadata files: app/robots.ts and app/sitemap.ts are served as /robots.txt and /sitemap.xml."""
    for sf in sorted(idx.files.values(), key=lambda f: f.path):
        m = re.match(r"^(?:src/)?app/(robots|sitemap)\.(?:ts|js|tsx|jsx)$", sf.path)
        if m:
            _add(facts, sf, 1, "GET", "/robots.txt" if m.group(1) == "robots" else "/sitemap.xml", True, "next (metadata file)", made)


def run(idx, facts):
    made = set()
    for sf in sorted(idx.files.values(), key=lambda f: f.path):
        if TEST_PATH_RX.search(sf.path):
            continue
        lang = "typescript" if sf.lang in ("typescript", "javascript", "tsx") else sf.lang
        rules = [r for r in RULES if r[0] == lang]
        if not rules:
            continue
        text = _mask_comments(sf.text, lang)
        groups = _groups(text) if lang == "c_sharp" else {}
        for _lang, rx, routes, provider in rules:
            for m in re.finditer(rx, text):
                recv = m.group("recv")
                if provider == "@nestjs/swagger":
                    if recv != "SwaggerModule":
                        continue
                    after = text[m.end():m.end() + 400]
                    gp = _nest_global(text) if re.search(r"useGlobalPrefix\s*:\s*true", after) else ""
                else:
                    gp = ""
                if recv in groups:
                    if groups[recv] is None:
                        continue          # a group with a computed prefix: the full path is unknown
                    gp = groups[recv].strip("/")
                cond = _conditional(text, m.start())
                if provider == "@nestjs/swagger" and _major(idx, "@nestjs/swagger") >= 6:
                    routes = routes + [("GET", "{0}-yaml", True)]      # the YAML document was added in later majors
                for method, tpl, infra in routes:
                    path = _fill(tpl, m)
                    _add(facts, sf, sf.line_of_offset(m.start()), method, ("/" + gp if gp else "") + "/" + path.strip("/"), infra, provider, made, conditional=cond)
    _django(idx, facts, made)
    _go_debug(idx, facts, made)
    _fastapi_docs(idx, facts, made)
    _flask_static(idx, facts, made)
    _next_meta(idx, facts, made)
