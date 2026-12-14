"""Provided routes: HTTP routes whose handler is framework or library code and that exist because the
application enabled them (a mapping call, a URL include, a file the framework maps to a URL).
Each one is an entry point with `provided_by` set and no application handler. Routes that only serve
documentation, health or metadata are infrastructure; admin sites and API roots are regular entry points."""
import re
from ..model import evidence

DET = "provided"

TEST_PATH_RX = re.compile(r"(^|/)(tests?|__tests__|spec|e2e)/|\.(test|spec)\.[jt]sx?$|Tests?\.cs$|(^|/)test_[^/]*\.py$|_test\.py$|\.Tests?/", re.I)
# A registration inside a branch on the environment exists only in some deployments.
# The test is a whole member: IsDevelopment() / IsProduction() / IsStaging() / IsEnvironment(...) (on any receiver),
# NODE_ENV, or an isDev / isProd / isDevelopment / isProduction flag (case-sensitive: `thisProduct` and
# `IsDeviceLoginEnabled` are no environment tests).
DEV_COND_RX = re.compile(r"\bif\s*\(\s*!?\s*(?:(?:[\w.]+\.)?(?:IsDevelopment|IsProduction|IsStaging|IsEnvironment)\s*\(|[\w.]*\bNODE_ENV\b"
                         r"|(?:[\w.]+\.)?(?:is|IS_?)(?:Dev|Prod|DEV|PROD)(?:elopment|uction|ELOPMENT|UCTION)?\b)")

# (language, regex, [(method, path template, infrastructure)], provider). {0} is the first captured path,
# {0|default} uses the default when the argument is absent. The receiver is group "recv".
RULES = [
    # C# path arguments: a string literal or a `const string` / `static readonly string` member (group "ident")
    ("c_sharp", r"(?P<recv>\w+)\s*\.\s*MapHealthChecks\(\s*(?:\"([^\"]+)\"|(?P<ident>[A-Za-z_][\w.]*)(?=\s*[,)]))", [("ANY", "{0}", True)], "Microsoft.AspNetCore.Diagnostics.HealthChecks"),   # endpoints.Map: every method
    ("c_sharp", r"(?P<recv>\w+)\s*\.\s*MapOpenApi\(\s*(?:\"([^\"]+)\"|(?P<ident>[A-Za-z_][\w.]*))?\s*\)", [("GET", "{0|/openapi/v1.json}", True)], "Microsoft.AspNetCore.OpenApi"),     # AddOpenApi() names its document "v1"
    ("c_sharp", r"(?P<recv>\w+)\s*\.\s*MapScalarApiReference\(\s*(?:\"([^\"]+)\"|(?P<ident>[A-Za-z_][\w.]*)(?=\s*[,)]))?", [("GET", "{0|/scalar}", True), ("GET", "{0|/scalar}/{documentName}", True)], "Scalar.AspNetCore"),
    ("typescript", r"(?P<recv>\w+)\s*\.\s*setup\(\s*['\"`]([^'\"`$]+)['\"`]", [("GET", "{0}", True), ("GET", "{0}-json", True)], "@nestjs/swagger"),
]


class _Resolved:
    """A rule match whose identifier argument was replaced by the constant's value (for _fill)."""
    def __init__(self, m, value):
        self.m, self.re, self.value = m, m.re, value

    def group(self, n):
        return self.value if n == 2 else self.m.group(n)

    def start(self, *a):
        return self.m.start(*a)


def _cs_const(idx, sf, name):
    """The value of a C# `const string` / `static readonly string` member: `Name` in the same file, `Type.Name` in the
    file declaring class Type (or any file when unique); None when unknown or ambiguous."""
    parts = name.split(".")
    rx = r"\b(?:const|static\s+readonly|readonly\s+static)\s+string\s+" + re.escape(parts[-1]) + r"\s*=\s*@?\"([^\"]*)\"\s*;"
    if len(parts) == 1:
        vals = set(re.findall(rx, _mask_comments(sf.text, "c_sharp")))
    else:
        vals = set()
        for x in idx.files.values():
            if x.lang == "c_sharp" and re.search(r"\b(?:class|struct|record|interface)\s+" + re.escape(parts[-2]) + r"\b", x.text):
                vals |= set(re.findall(rx, _mask_comments(x.text, "c_sharp")))
    return vals.pop() if len(vals) == 1 else None


def _nswag(idx, facts, made):
    """NSwag middleware: `UseOpenApi(o => o.Path = ...)` serves the document (default
    /swagger/{documentName}/swagger.json), `UseSwaggerUi(s => s.Path = ...)` / `UseSwaggerUi3` the UI (default
    /swagger, and <path>/index.html), `UseReDoc` the ReDoc page (default /redoc); FastEndpoints.Swagger's
    `UseSwaggerGen([config], [uiConfig])` is UseOpenApi + UseSwaggerUi with the two option lambdas. {documentName}
    is each document name registered (`DocumentName = "..."` in AddOpenApiDocument / SwaggerDocument; NSwag's
    default "v1")."""
    prov = "NSwag.AspNetCore"
    docs = set()
    for sf in idx.files.values():
        if sf.lang == "c_sharp" and not TEST_PATH_RX.search(sf.path) and "DocumentName" in sf.text:
            docs |= set(re.findall(r"\bDocumentName\s*=\s*\"([^\"]+)\"", _mask_comments(sf.text, "c_sharp")))
    docs = sorted(docs) or ["v1"]
    # UseReDoc is also Swashbuckle.AspNetCore.ReDoc's (options RoutePrefix, default "api-docs"): NSwag's only when NSwag
    # is in use (its package, a document registration or its other middleware) and the options are not Swashbuckle's
    nswag_used = any(x.lang == "c_sharp" and not TEST_PATH_RX.search(x.path)
                     and re.search(r"\b(?:using\s+NSwag\b|AddOpenApiDocument|AddSwaggerDocument|SwaggerDocument\s*\(|UseOpenApi|UseSwaggerUi3?|UseSwaggerGen)\b", x.text)
                     for x in idx.files.values())
    if not nswag_used:
        import os
        for p in getattr(idx, "config_files", ()):
            if p.endswith(".csproj"):
                try:
                    with open(os.path.join(idx.root, p), encoding="utf-8", errors="replace") as fh:
                        if re.search(r"<PackageReference\s+Include\s*=\s*\"(?:NSwag\.AspNetCore|FastEndpoints\.Swagger)\"", fh.read()):
                            nswag_used = True
                            break
                except OSError:
                    pass
    for sf in sorted(idx.files.values(), key=lambda f: f.path):
        if sf.lang != "c_sharp" or TEST_PATH_RX.search(sf.path) or not re.search(r"\b(?:UseOpenApi|UseSwaggerUi3?|UseReDoc|UseSwaggerGen)\s*\(", sf.text):
            continue
        text = _mask_comments(sf.text, "c_sharp")
        for m in re.finditer(r"\.\s*(UseOpenApi|UseSwaggerUi3?|UseReDoc|UseSwaggerGen)\s*\(", text):
            args = _top_args(_call_args(text, m.end() - 1) or "")
            line, cond = sf.line_of_offset(m.start()), _conditional(text, m.start())
            anon = _before_authorization(text, m.start())
            kind = m.group(1)
            if kind == "UseReDoc" and (not nswag_used or any(re.search(r"\bRoutePrefix\b", a) for a in args)):
                continue                 # Swashbuckle's ReDoc middleware, handled (or not) as Swashbuckle

            def path_of(arg, default):
                if arg is None or not re.search(r"\.\s*Path\s*=", arg):
                    return default
                pm = re.search(r"\.\s*Path\s*=\s*\"([^\"]*)\"", arg)
                return pm.group(1) if pm else None          # a computed path: unknown
            routes = []
            if kind in ("UseOpenApi", "UseSwaggerGen"):
                doc = path_of(args[0] if args else None, "/swagger/{documentName}/swagger.json")
                if doc is not None:
                    routes += [doc.replace("{documentName}", d) for d in docs] if "{documentName}" in doc else [doc]
            if kind != "UseOpenApi":
                ui_arg = (args[1] if len(args) > 1 else None) if kind == "UseSwaggerGen" else (args[0] if args else None)
                ui = path_of(ui_arg, "/redoc" if kind == "UseReDoc" else "/swagger")
                if ui is not None:
                    routes += [ui or "/", ui.rstrip("/") + "/index.html"]
            for path in routes:
                _add(facts, sf, line, "GET", path, True, prov if kind != "UseSwaggerGen" else "FastEndpoints.Swagger", made, conditional=cond, anonymous=anon)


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


def _match_back(text, close_at, o, c):
    """Index of the bracket `o` that opens the one closing at text[close_at], or -1."""
    depth, i = 0, close_at
    while i >= 0:
        ch = text[i]
        if ch == c:
            depth += 1
        elif ch == o:
            depth -= 1
            if depth == 0:
                return i
        i -= 1
    return -1


def _match_forward(text, open_at, o="(", c=")"):
    """Offset of the bracket closing the one at text[open_at], or -1."""
    d = 0
    for k in range(open_at, len(text)):
        if text[k] == o:
            d += 1
        elif text[k] == c:
            d -= 1
            if d == 0:
                return k
    return -1


def _conditional(text, offset):
    """True when the registration sits inside an `if` on the environment (the nearest enclosing open brace,
    or the statement right after a brace-less `if`), or in the `else` branch of one (blocks with nested braces
    included, else-if chains followed upwards)."""
    head = text[:offset]

    def env_if(seg):
        """`seg` ends with an `if (<environment test> ...)` and nothing after it."""
        last = None
        for m in DEV_COND_RX.finditer(seg):
            last = m
        if last is None:
            return False
        rest = seg[last.end():]
        if not re.search(r"[;{}]", rest):
            return bool(re.search(r"\)\s*(?:[\w.]+\s*)?$", rest))       # `if (...)` then the call's receiver
        return False

    def guarded(end, depth=0):
        """Does code that starts at head[end] run only in some environments, judged by what precedes it:
        `if (env) <here>`, `if (env) {...} else <here>`, `if (env) ... else if (x) ... else <here>`?"""
        if depth > 10:
            return False
        seg = head[:end].rstrip()
        em = re.search(r"\belse\s*$", seg)
        if em:
            before = seg[:em.start()].rstrip()
            if before.endswith("}"):
                o = _match_back(before, len(before) - 1, "{", "}")
                return o >= 0 and guarded(o, depth + 1)
            if before.endswith(";"):
                # a brace-less branch: `if (c) stmt; else <here>` or `else if (c) stmt; else <here>`
                j, d = len(before) - 2, 0
                while j >= 0:
                    ch = before[j]
                    if ch in ")]":
                        d += 1
                    elif ch in "([":
                        d -= 1
                    elif ch in ";{}" and d == 0:
                        break
                    j -= 1
                im = re.match(r"\s*(?:else\s+)?(if)\s*\(", before[j + 1:])
                if not im:
                    return False
                p_if = j + 1 + im.start(1)
                close = _match_forward(before, j + 1 + im.end() - 1)
                if close < 0:
                    return False
                if DEV_COND_RX.match("if " + before[j + 1 + im.end() - 1:close + 1]):
                    return True
                return bool(re.search(r"\belse\s*$", before[:p_if])) and guarded(p_if, depth + 1)
            return False
        if seg.endswith(")"):
            o = _match_back(seg, len(seg) - 1, "(", ")")
            if o >= 0 and re.search(r"\bif\s*$", seg[:o]):
                if DEV_COND_RX.match("if " + seg[o:]):
                    return True
                im = re.search(r"\bif\s*$", seg[:o])
                return bool(re.search(r"\belse\s*$", seg[:im.start()])) and guarded(im.start(), depth + 1)
        return False
    depth, i, boundary = 0, len(head) - 1, None
    while i >= 0:
        ch = head[i]
        if ch == "}":
            if depth == 0 and boundary is None:
                boundary = i
            depth += 1
        elif ch == "{":
            if depth == 0:
                if boundary is None:
                    boundary = i
                if guarded(i):
                    return True               # an enclosing block guarded by the environment
            else:
                depth -= 1
        elif ch == ";" and depth == 0 and boundary is None:
            boundary = i
        i -= 1
    # a brace-less `if (env.IsDevelopment()) app.UseSwagger();` or `... else app.UseSwagger();`: the condition right before the call
    start = (boundary + 1) if boundary is not None else 0
    if env_if(head[start:]):
        return True
    em = re.match(r"\s*else\b", head[start:])
    return boundary is not None and head[boundary] in "};" and em is not None \
        and re.fullmatch(r"\s*(?:[\w.]+\s*)?", head[start + em.end():]) is not None and guarded(start + em.end())


def _router(facts, sf, made):
    if sf.path not in made:
        facts.add("router", DET, evidence(sf, 1, None, DET), file=sf.path, local="<provided>", own_prefix="", root=True, no_global_prefix=True)
        made.add(sf.path)


def _add(facts, sf, line, method, path, infra, provider, made, controls=(), conditional=False, anonymous=False):
    _router(facts, sf, made)
    path = "/" + path.strip("/") if path.strip("/") else "/"
    attrs = dict(route_controls=list(controls), handler_scope="provided", provided_by=provider, infrastructure=infra)
    if conditional:
        attrs["conditional"] = True
    if anonymous:
        attrs["anonymous"] = True
    facts.add("entry_point", DET, evidence(sf, line, None, DET), file=sf.path, protocol="http", method=method, path=path, router="<provided>", **attrs)


def _groups(text):
    """var g = app.MapGroup("/api") -> {g: "/api"} (nested groups joined); a group with a computed prefix maps to None."""
    out = {}
    for m in re.finditer(r"\b(?:var|RouteGroupBuilder)\s+(\w+)\s*=\s*(\w+)\s*\.\s*MapGroup\(\s*(?:\"([^\"]*)\")?", text):
        parent = out.get(m.group(2), "") if m.group(2) in out else ""
        out[m.group(1)] = None if m.group(3) is None or parent is None else parent.rstrip("/") + "/" + m.group(3).strip("/")
    return out


def _nest_prefix_fact(facts, sf):
    """The global prefix the Nest detector resolved for the application bootstrapped in this file (a configuration
    value), else ''."""
    for g in facts.by_kind("global_prefix"):
        if g["file"] == sf.path and g.get("detector", "").startswith("nest"):
            return g["prefix"].strip("/")
    return ""


def _nest_swagger_routes(idx, m, after):
    """The routes SwaggerModule.setup(path, app, document, options) registers on the HTTP adapter. From major 6 the UI
    is served by the module itself: GET <path>, <path>/index.html, <path>/swagger-ui-init.js and the same script
    under <path>/<last path segment>/ (relative to the page when it is opened with a trailing slash); the JSON and
    YAML documents at <path>-json / <path>-yaml unless jsonDocumentUrl / yamlDocumentUrl move them. `ui: false` /
    `swaggerUiEnabled: false` drop the UI routes, `raw: false` (or a list) the documents."""
    major = _major(idx, "@nestjs/swagger")
    path = m.group(2).strip("/")
    opts = after.split(");", 1)[0]
    ui = not re.search(r"\b(?:ui|swaggerUiEnabled)\s*:\s*false\b", opts)
    raw = re.search(r"\braw\s*:\s*(false|\[[^\]]*\])", opts)
    kinds = {"json", "yaml"} if raw is None else set() if raw.group(1) == "false" else set(re.findall(r"json|yaml", raw.group(1)))
    out = []
    if ui:
        out.append(("GET", path, True))
        if major >= 6:
            last = path.split("/")[-1]
            out += [("GET", path + "/index.html", True), ("GET", path + "/swagger-ui-init.js", True)]
            if last:
                out.append(("GET", path + "/" + last + "/swagger-ui-init.js", True))
    if "json" in kinds:
        j = re.search(r"jsonDocumentUrl\s*:\s*['\"`]([^'\"`$]+)['\"`]", opts)
        out.append(("GET", j.group(1) if j else path + "-json", True))
    if "yaml" in kinds and major >= 6:
        y = re.search(r"yamlDocumentUrl\s*:\s*['\"`]([^'\"`$]+)['\"`]", opts)
        out.append(("GET", y.group(1) if y else path + "-yaml", True))
    return out


def _nest_global(text):
    m = re.search(r"\.setGlobalPrefix\(\s*['\"`]([^'\"`]+)['\"`]", text)
    return m.group(1).strip("/") if m else ""


_URLCONF_RX = re.compile(r"^urlpatterns\s*(?::[^=\n]+)?\+?=", re.M)


def _django(idx, facts, made):
    roots = {r["file"] for r in facts.by_kind("router") if r.get("root") and r.get("detector") != DET}
    py = {f.path: f for f in idx.files.values() if f.lang == "python"}
    for sf in sorted((f for p, f in py.items() if p.endswith("urls.py") and p in roots), key=lambda f: f.path):
        text = _mask_comments(sf.text, "python")
        if _URLCONF_RX.search(text):
            continue                 # a URLconf: the Python detector emits the API root on the URL list that mounts it (prefixes joined)
        # admin.site.urls: the admin's URL set is emitted by the Python detector, which knows the registered models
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
    _django_files(idx, facts, made, roots, py)


# django-debug-toolbar: toolbar.get_urls() (render_panel) and the URLs of its default panels (SQL, templates, history)
DJDT_ROUTES = [("GET", "render_panel"), ("POST", "sql_select"), ("POST", "sql_explain"), ("POST", "sql_profile"),
               ("GET", "template_source"), ("GET", "history_sidebar"), ("GET", "history_refresh")]


def _django_setting(pys, name):
    """Literal value of a Django setting assigned in the settings modules (an f-string over module constants
    resolved), else None when absent or computed."""
    vals = set()
    for sf in pys:
        text = _mask_comments(sf.text, "python")
        for m in re.finditer(r"^[ \t]*" + name + r"\s*(?::[^=\n]+)?=\s*(f?)(['\"])([^'\"\n]*)\2\s*$", text, re.M):
            v = m.group(3)
            if m.group(1):
                def const(mm):
                    c = {cm.group(1) for f in pys for cm in re.finditer(r"^[ \t]*" + re.escape(mm.group(1)) + r"\s*=\s*['\"]([^'\"\n]*)['\"]\s*$", f.text, re.M)}
                    return c.pop() if len(c) == 1 else "\0"
                v = re.sub(r"\{(\w+)\}", const, v)
                if "\0" in v or "{" in v:
                    return None
            vals.add(v)
        if re.search(r"^[ \t]*" + name + r"\s*=[ \t]*(?=\S)(?!f?['\"])", text, re.M):
            return None
    return vals.pop() if len(vals) == 1 else None


def _django_files(idx, facts, made, roots, py):
    """Django file serving and django-debug-toolbar:
    - `urlpatterns += static(settings.MEDIA_URL, ...)` in the root URLconf serves <MEDIA_URL><path> (django.conf.urls.static;
      Django adds it only while DEBUG is on, so a settings module that only sets DEBUG = False drops it);
    - WhiteNoiseMiddleware in MIDDLEWARE serves <STATIC_URL><path> ahead of the URLconf;
    - path("<prefix>", include("debug_toolbar.urls")) / include(debug_toolbar.urls) / debug_toolbar_urls(prefix=...) in the
      root URLconf or a helper it calls mounts the toolbar's views."""
    pys = [f for p, f in sorted(py.items()) if not TEST_PATH_RX.search(p)]
    settings = [f for f in pys if re.search(r"^[ \t]*(INSTALLED_APPS|MIDDLEWARE|STATIC_URL|MEDIA_URL|DEBUG)\s*[:=+]", f.text, re.M)]
    debugs = {m.group(1) for f in settings for m in re.finditer(r"^DEBUG\s*=\s*(.+?)\s*$", _mask_comments(f.text, "python"), re.M)}
    debug_off = bool(debugs) and debugs == {"False"}
    for sf in pys:
        if sf.path not in roots or not sf.path.endswith("urls.py"):
            continue
        text = _mask_comments(sf.text, "python")
        for m in re.finditer(r"\bstatic\(\s*settings\.(MEDIA_URL|STATIC_URL)\b", text):
            if debug_off or not sf.bindings.get("static", "").startswith("django.conf.urls.static"):
                continue
            url = _django_setting(settings, m.group(1))
            if url and not re.match(r"^\w+://", url):      # static() returns no URL unless DEBUG is on: conditional
                _add(facts, sf, sf.line_of_offset(m.start()), "GET", "/" + url.strip("/") + "/{path}", False, "django.conf.urls.static", made, conditional=True)
    mw = next(((f, m) for f in settings for m in [re.search(r"['\"]whitenoise\.middleware\.WhiteNoiseMiddleware['\"]", _mask_comments(f.text, "python"))] if m), None)
    if mw:
        url = _django_setting(settings, "STATIC_URL")
        if url and not re.match(r"^\w+://", url):
            _add(facts, mw[0], mw[0].line_of_offset(mw[1].start()), "GET", "/" + url.strip("/") + "/{path}", False, "whitenoise", made)
    for sf in pys:
        if "debug_toolbar" not in sf.text or (sf.path.endswith("urls.py") and sf.path not in roots):
            continue                 # an included URLconf adds its own mount prefix, which is not joined here
        text = _mask_comments(sf.text, "python")
        if _URLCONF_RX.search(text):
            continue                 # a URLconf: the Python detector emits the toolbar on the URL list that mounts it
        hits = [(m.start(), m.group(1)) for m in re.finditer(r"(?:path|re_path|url)\(\s*r?['\"]\^?([^'\"$]*)\$?['\"]\s*,\s*include\(\s*(?:['\"]debug_toolbar\.urls['\"]|debug_toolbar\.urls)\s*[,)]", text)]
        for m in re.finditer(r"\bdebug_toolbar_urls\(\s*(?:prefix\s*=\s*)?(?:['\"]([^'\"]*)['\"])?", text):
            if sf.bindings.get("debug_toolbar_urls", "").startswith("debug_toolbar"):
                hits.append((m.start(), m.group(1) if m.group(1) is not None else "__debug__"))
        for at, pre in hits:
            for method, view in DJDT_ROUTES:
                _add(facts, sf, sf.line_of_offset(at), method, "/" + pre.strip("/") + "/" + view, False, "django-debug-toolbar", made)


def _call_args(text, open_at):
    """Text between the parenthesis (or brace) at `open_at` and its match."""
    pairs = {"(": ")", "{": "}"}
    o, c = text[open_at], pairs[text[open_at]]
    depth, i = 0, open_at
    while i < len(text):
        depth += 1 if text[i] == o else -1 if text[i] == c else 0
        if depth == 0:
            return text[open_at + 1:i]
        i += 1
    return text[open_at + 1:]


def _serves_default_mux(text, pkg_text=None):
    """The program listens with http.DefaultServeMux: a nil handler, the mux by name, or a Server without a Handler
    that keeps none (net/http: a nil Server.Handler means DefaultServeMux at serve time, so a later
    `x.Handler = h` on the variable or field holding that Server sets its own)."""
    if re.search(r"\bListenAndServe(?:TLS)?\([^\n]*,\s*(?:nil|http\.DefaultServeMux)\s*\)|\bHandler\s*:\s*(?:nil|http\.DefaultServeMux)\b|http\.Serve\([^\n]*,\s*(?:nil|http\.DefaultServeMux)\s*\)", text):
        return True
    for m in re.finditer(r"\bhttp\.Server\s*\{", text):
        if "Handler" in _call_args(text, m.end() - 1):
            continue
        holder = re.search(r"(\.?)(\w+)\s*(:=|=|:)\s*&?\s*$", text[max(0, m.start() - 80):m.start()])
        if holder:
            if holder.group(3) == ":" or holder.group(1):
                # a struct field: set through any value of the struct in the package (s.server.Handler = h)
                scope, ref = pkg_text or text, r"\." + re.escape(holder.group(2))
            else:
                # a variable: the assignment must reach this binding. A variable declared inside a function
                # (gofmt: the function runs from `func` at column 0 to `}` at column 0) is set within it.
                fs = [f for f in re.finditer(r"(?m)^func\b", text[:m.start()])]
                fe = re.compile(r"(?m)^\}").search(text, m.start()) if fs else None
                scope = text[fs[-1].start():fe.end()] if fs and fe else (pkg_text or text)
                ref = r"(?<![\w.])" + re.escape(holder.group(2))
            if re.search(ref + r"\.Handler\s*=\s*(?!nil\b|http\.DefaultServeMux\b)\S", scope):
                continue                 # the Handler is set after the Server is built
        return True
    return False


def _go_debug(idx, facts, made):
    """Go: a blank import of net/http/pprof or expvar registers GET handlers on http.DefaultServeMux; they are
    served when that program listens with the default mux. gin-contrib/pprof and chi's Profiler mount the same
    handlers on a router."""
    import os
    gos = [sf for sf in sorted(idx.files.values(), key=lambda f: f.path) if sf.lang == "go" and not TEST_PATH_RX.search(sf.path) and not sf.path.endswith("_test.go")]
    masked = {sf.path: _mask_comments(sf.text, "go") for sf in gos}
    listens, default, pkg = {}, {}, {}
    for sf in gos:
        pkg[os.path.dirname(sf.path)] = pkg.get(os.path.dirname(sf.path), "") + "\n" + masked[sf.path]
    for sf in gos:
        d = os.path.dirname(sf.path)
        if re.search(r"\bListenAndServe|\bhttp\.Serve\(|\bhttp\.Server\s*\{", masked[sf.path]):
            listens[d] = True
            default[d] = default.get(d, False) or _serves_default_mux(masked[sf.path], pkg[d])
    for sf in gos:
        text = masked[sf.path]
        d = os.path.dirname(sf.path)
        # a program that listens decides for itself; a library package is served by whichever program uses the default mux
        default_mux = default[d] if listens.get(d) else any(default.values())
        for rx, path, provider in ((r"_\s+\"net/http/pprof\"", "/debug/pprof/*", "net/http/pprof"), (r"_\s+\"expvar\"", "/debug/vars", "expvar")):
            m = re.search(rx, text)
            if m and default_mux:
                _add(facts, sf, sf.line_of_offset(m.start()), "GET", path, False, provider, made)
        if "github.com/gin-contrib/pprof" in text:
            groups = {}                      # g := r.Group("/admin"): the routes are registered under the group's prefix
            for gm in re.finditer(r"\b(\w+)\s*:?=\s*(\w+)\.Group\(\s*\"([^\"]*)\"", text):
                groups[gm.group(1)] = groups.get(gm.group(2), "").rstrip("/") + "/" + gm.group(3).strip("/")
            for m in re.finditer(r"\bpprof\.(?:Register|RouteRegister)\(\s*([\w.]+)\s*(?:,\s*\"([^\"]*)\")?\s*\)", text):
                pre = groups.get(m.group(1), "").rstrip("/")
                _add(facts, sf, sf.line_of_offset(m.start()), "GET", pre + "/" + (m.group(2) or "/debug/pprof").strip("/") + "/*", False, "gin-contrib/pprof", made)
        for m in re.finditer(r"\.Mount\(\s*\"([^\"]+)\"\s*,\s*middleware\.Profiler\(\)", text):
            prefix = ""
            for rm in re.finditer(r"\.Route\(\s*\"([^\"]*)\"\s*,\s*func\s*\([^)]*\)\s*\{", text[:m.start()]):
                if rm.end() + len(_call_args(text, rm.end() - 1)) > m.start():       # the Mount sits inside this Route closure
                    prefix = prefix.rstrip("/") + "/" + rm.group(1).strip("/")
            _add(facts, sf, sf.line_of_offset(m.start()), "ANY", prefix.rstrip("/") + "/" + m.group(1).strip("/") + "/*", False, "chi middleware.Profiler", made)


_UNKNOWN = object()


def _fastapi_docs(idx, facts, made):
    """FastAPI serves the OpenAPI document, Swagger UI, its OAuth redirect page and ReDoc unless their URL arguments
    are None. Without the document there are no pages. A URL the code computes is left out rather than guessed."""
    consts = {}
    def const(name):
        if name not in consts:
            vals = set()
            for f in idx.files.values():
                if f.lang != "python" or TEST_PATH_RX.search(f.path):
                    continue
                for m in re.finditer(r"^\s*" + re.escape(name) + r"\s*(?::\s*[^=\n]+)?\s*=\s*([^\n]*)", f.text, re.M):
                    lit = re.fullmatch(r"\s*(['\"])([^'\"]*)\1\s*(?:#.*)?", m.group(1))
                    vals.add(lit.group(2) if lit else _UNKNOWN)
            consts[name] = vals.pop() if len(vals) == 1 else _UNKNOWN
        return consts[name]
    def value(args, key, default):
        m = re.search(r"\b" + key + r"\s*=\s*([^,\n]*(?:\([^()\n]*\)[^,\n]*)*)", args)
        if not m:
            return default
        v = m.group(1).strip()
        if v == "None":
            return None
        lits = re.findall(r"f?(['\"])([^'\"]*)\1", v)
        if re.search(r"\bif\b.*\belse\b", v):                # None if prod else "/docs": served in some configuration
            return lits[0][1] if len(lits) == 1 and "{" not in lits[0][1] else _UNKNOWN
        if re.fullmatch(r"f?(['\"])[^'\"]*\1", v):
            out = re.sub(r"\{([\w.]+)\}", lambda mm: (lambda c: "\0" if c is _UNKNOWN else c)(const(mm.group(1).split(".")[-1])), lits[0][1]) if v[0] == "f" else lits[0][1]
            return _UNKNOWN if "\0" in out else out
        return const(v.split(".")[-1]) if re.fullmatch(r"[\w.]+", v) else _UNKNOWN
    pys = sorted((f for f in idx.files.values() if f.lang == "python" and not TEST_PATH_RX.search(f.path)), key=lambda f: f.path)
    for sf in pys:
        text = _mask_comments(sf.text, "python")
        for m in re.finditer(r"(?:(\w+)\s*(?::\s*[\w.]+\s*)?=|\breturn)\s*FastAPI\(", text):
            args = _call_args(text, m.end() - 1)
            km = re.search(r"\*\*\s*(?:[\w.]+\.)?(\w+)\s*(?:\(\s*\))?\s*,?\s*$", args.strip())
            if km and args.strip().startswith("**"):
                # FastAPI(**settings.fastapi_kwargs): the dict a method or property of that name returns
                dicts = [_call_args(f.text, dm.end() - 1) for f in pys for dm in re.finditer(r"def\s+" + re.escape(km.group(1)) + r"\([^)]*\)[^:]*:\s*(?:\n\s*(?:\"\"\"[^\"]*\"\"\"|#[^\n]*))*\s*return\s*\{", f.text)]
                if len(dicts) != 1:
                    continue             # the URLs are not visible here
                args = re.sub(r"['\"](\w+)['\"]\s*:", r"\1=", dicts[0])
            elif re.search(r"\*\*\s*\w", args):
                continue
            prefix = ""
            if m.group(1):               # a sub-application: app.mount("/api/v1", v1)
                for f in pys:
                    mm = re.search(r"\.mount\(\s*['\"]([^'\"]*)['\"]\s*,\s*" + re.escape(m.group(1)) + r"\s*[,)]", f.text)
                    if mm:
                        prefix = mm.group(1).rstrip("/")
                        break
            line = sf.line_of_offset(m.start())
            spec = value(args, "openapi_url", "/openapi.json")
            if not spec:
                continue                 # no schema document: FastAPI serves no docs pages either
            if spec is not _UNKNOWN:
                _add(facts, sf, line, "GET", prefix + spec, True, "fastapi", made)
            docs, redoc = value(args, "docs_url", "/docs"), value(args, "redoc_url", "/redoc")
            oauth = value(args, "swagger_ui_oauth2_redirect_url", "/docs/oauth2-redirect")
            if docs and docs is not _UNKNOWN:
                _add(facts, sf, line, "GET", prefix + docs, True, "fastapi", made)
            if docs and docs is not _UNKNOWN and oauth and oauth is not _UNKNOWN:
                _add(facts, sf, line, "GET", prefix + oauth, True, "fastapi", made)
            if redoc and redoc is not _UNKNOWN:
                _add(facts, sf, line, "GET", prefix + redoc, True, "fastapi", made)


def _flask_static(idx, facts, made):
    """Flask serves the application's static folder at static_url_path (default /static) and a blueprint's at its
    own prefix. Flask registers the route whether or not the folder exists; it is listed only when the folder is
    there, because nothing can be fetched otherwise. A folder or URL the code computes is left out."""
    import os
    def lit(args, key):
        m = re.search(r"\b" + key + r"\s*=\s*([^,\n]*(?:\([^()\n]*\)[^,\n]*)*)", args)
        if not m:
            return None, False
        s_ = re.fullmatch(r"\s*(['\"])([^'\"]*)\1\s*", m.group(1))
        return (s_.group(2), True) if s_ else (_UNKNOWN if m.group(1).strip() != "None" else None, True)
    for sf in sorted((f for f in idx.files.values() if f.lang == "python" and not TEST_PATH_RX.search(f.path)), key=lambda f: f.path):
        text = _mask_comments(sf.text, "python")
        for m in re.finditer(r"=\s*(Flask|Blueprint)\(", text):
            args = _call_args(text, m.end() - 1)
            folder, given = lit(args, "static_folder")
            url, url_given = lit(args, "static_url_path")
            bp = m.group(1) == "Blueprint"
            if bp and not given or given and folder is None or folder is _UNKNOWN or url is _UNKNOWN or re.search(r"\*\*\s*\w", args):
                continue
            folder = folder or "static"
            if not os.path.isdir(os.path.join(idx.root, os.path.dirname(sf.path), folder)):
                continue
            url = url if url_given and url is not None else "/" + os.path.basename(folder.rstrip("/"))
            if bp:
                pre, pre_given = lit(args, "url_prefix")
                if not pre_given or not pre or pre is _UNKNOWN:
                    continue             # without its own prefix the application's static route answers first
                url = pre.rstrip("/") + "/" + url.strip("/")
            _add(facts, sf, sf.line_of_offset(m.start()), "GET", url.rstrip("/") + "/*", False, "flask static folder", made)


def _before_authorization(text, offset):
    """ASP.NET Core middleware registered before UseAuthorization() in the same pipeline answers requests that the
    authorization middleware never sees: the fallback policy does not cover it (static files, Swagger). Only when
    UseAuthorization() is called later in the same method body (or lambda, or the top-level statements) and nowhere
    earlier in the file: text order is pipeline order only within one body. Otherwise (a helper method called from
    elsewhere, a branch pipeline) the order is unknown and the service-wide controls stay."""
    rx = re.compile(r"\.\s*UseAuthorization\s*\(")
    if rx.search(text[:offset]):
        return False
    body = _enclosing_body(text, offset)
    return body is not None and any(_enclosing_body(text, m.start()) == body for m in rx.finditer(text, offset))


_FLOW_HEAD_RX = re.compile(r"(?:\b(?:if|for|foreach|while|using|lock|switch|catch|fixed)\s*$|\b(?:else|try|finally|do|checked|unchecked|unsafe)\s*$)")


def _enclosing_body(text, offset):
    """The opening-brace offset of the method, constructor, local function or lambda body that holds `offset`
    (if/else/loop/using/try blocks are looked through); -1 for top-level statements; None inside a type or
    namespace body outside any member (unknown)."""
    depth, i = 0, offset - 1
    while i >= 0:
        ch = text[i]
        if ch == "}":
            depth += 1
        elif ch == "{":
            if depth:
                depth -= 1
            else:
                seg = text[:i].rstrip()
                if seg.endswith(")"):
                    o = _match_back(seg, len(seg) - 1, "(", ")")
                    if o >= 0 and _FLOW_HEAD_RX.search(seg[:o].rstrip()):
                        i -= 1
                        continue
                elif _FLOW_HEAD_RX.search(seg):
                    i -= 1
                    continue
                if re.search(r"\b(?:class|struct|record|interface|namespace)\b[^;{}()]*$", seg) or seg.endswith("="):
                    return None              # a type or namespace body, or an object/collection initialiser
                return i
        i -= 1
    return -1


def _swashbuckle(idx, facts, made):
    """Swashbuckle.AspNetCore: `UseSwagger()` serves the generated document, `UseSwaggerUI()` the
    UI under its route prefix ("swagger" unless RoutePrefix is set)."""
    prov = "Swashbuckle.AspNetCore"
    for sf in sorted(idx.files.values(), key=lambda f: f.path):
        if sf.lang != "c_sharp" or TEST_PATH_RX.search(sf.path) or "UseSwagger" not in sf.text:
            continue
        text = _mask_comments(sf.text, "c_sharp")
        for m in re.finditer(r"\.\s*UseSwagger(UI)?\s*\(", text):
            args = _call_args(text, m.end() - 1) or ""
            line, cond = sf.line_of_offset(m.start()), _conditional(text, m.start())
            anon = _before_authorization(text, m.start())
            if m.group(1):
                rp = re.search(r"RoutePrefix\s*=\s*(?:\"([^\"]*)\"|(string\.Empty|String\.Empty))", args)
                if re.search(r"RoutePrefix\s*=", args) and not rp:
                    continue            # a computed prefix: the path is unknown
                prefix = ("/" + rp.group(1).strip("/") if rp.group(1) and rp.group(1).strip("/") else "") if rp else "/swagger"
                for path in ((prefix or "/"), prefix + "/index.html") + ((prefix + "/*",) if prefix else ()):
                    _add(facts, sf, line, "GET", path, True, prov, made, conditional=cond, anonymous=anon)
            else:
                rt = re.search(r"RouteTemplate\s*=\s*\"([^\"]+)\"", args)
                if re.search(r"RouteTemplate\s*=", args) and not rt:
                    continue
                tpl = rt.group(1) if rt else "swagger/{documentName}/swagger.json"
                tpl = re.sub(r"\{(\w+):(?:[^{}]|\{[^{}]*\})*\}", r"{\1}", tpl).replace("{extension}", "json")
                _add(facts, sf, line, "GET", tpl, True, prov, made, conditional=cond, anonymous=anon)


def _top_args(args):
    """The top-level arguments of a call's argument text (brackets, braces and string literals respected)."""
    out, depth, cur, q, i = [], 0, [], None, 0
    while i < len(args):
        ch = args[i]
        cur.append(ch)
        if q:
            if ch == "\\" and q == '"' and i + 1 < len(args):
                cur.append(args[i + 1]); i += 1
            elif ch == q:
                q = None
        elif ch in "\"'":
            q = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            cur.pop(); out.append("".join(cur)); cur = []
        i += 1
    if "".join(cur).strip() or out:
        out.append("".join(cur))
    return out


def _aspnet_static(idx, facts, made):
    """ASP.NET Core static files and SPA fallback: UseStaticFiles() / UseFileServer() / MapStaticAssets() serve the
    web root (wwwroot, or the RequestPath / StaticWebAssets prefix given in the options) as GET <prefix>/*;
    MapFallbackToFile([pattern,] "index.html") serves the file for every unmatched path ("{*path:nonfile}") as GET
    /* (or the given pattern). Without a RequestPath the middleware serves the project's wwwroot folder, so it needs one."""
    import os
    for sf in sorted(idx.files.values(), key=lambda f: f.path):
        if sf.lang != "c_sharp" or TEST_PATH_RX.search(sf.path) or not re.search(r"\b(?:UseStaticFiles|UseFileServer|MapStaticAssets|MapFallbackToFile)\s*\(", sf.text):
            continue
        text = _mask_comments(sf.text, "c_sharp")
        groups = _groups(text)
        d, webroot = os.path.dirname(sf.path), False
        while True:                    # the project folder (nearest .csproj upwards) holds wwwroot
            if os.path.isdir(os.path.join(idx.root, d, "wwwroot")):
                webroot = True
                break
            if not d or any(n.endswith(".csproj") for n in os.listdir(os.path.join(idx.root, d))):
                break
            d = os.path.dirname(d)
        seen = set()
        for m in re.finditer(r"(?P<recv>\w+)\s*\.\s*(UseStaticFiles|UseFileServer|MapStaticAssets|MapFallbackToFile)\s*\(", text):
            args = _call_args(text, m.end() - 1) or ""
            kind = m.group(2)
            top = _top_args(args)
            lit = [re.fullmatch(r'\s*@?"([^"]*)"\s*', a) for a in top]
            anon = False
            if kind == "MapFallbackToFile":
                # (filePath), (filePath, options), (pattern, filePath), (pattern, filePath, options)
                if not top or not lit[0]:
                    continue
                pattern = lit[0].group(1) if len(top) >= 2 and lit[1] else "{*path:nonfile}"
                path = re.sub(r"\{\*{1,2}[^{}]*\}", "*", pattern)
                gp = groups.get(m.group("recv"), "") if m.group("recv") in groups else ""
                if gp is None:
                    continue
                path = (gp or "").rstrip("/") + "/" + path.strip("/")
            else:
                if len(top) == 1 and lit[0]:
                    args = 'RequestPath = "' + lit[0].group(1) + '"'     # UseStaticFiles(string requestPath)
                ident = re.fullmatch(r"\s*(?!true\b|false\b)([A-Za-z_]\w*)\s*", args)
                if ident:                # options passed as a variable: what its initializer and assignments set
                    v = re.escape(ident.group(1))
                    parts = [text[o.end():o.end() + 2000].split("}", 1)[0] for o in re.finditer(r"\b" + v + r"\s*=\s*new\b[^;{]*\{", text)]
                    parts += [a.group(0) for a in re.finditer(r"\b" + v + r"\s*\.\s*(?:RequestPath|FileProvider)\s*=[^;]*", text)]
                    if not parts and not re.search(r"\b" + v + r"\s*=\s*new\b", text):
                        continue         # options built elsewhere: the URL is unknown
                    args = "\n".join(parts)
                rp = re.search(r"RequestPath\s*=\s*(?:new\s+PathString\s*\(\s*)?\"([^\"]*)\"", args)
                if re.search(r"RequestPath\s*=", args) and not rp:
                    continue             # a computed request path: the URL is unknown
                if not rp and not webroot and not re.search(r"FileProvider\s*=", args):
                    continue             # nothing to serve: no web root folder and no file provider
                path = (rp.group(1).rstrip("/") if rp else "") + "/*"
                # middleware (not an endpoint): ahead of UseAuthorization the fallback policy does not cover it
                anon = kind != "MapStaticAssets" and _before_authorization(text, m.start())
            path = re.sub(r"\{(\w+)(?::[^{}]*)?\}", r"{\1}", path)
            if path in seen:
                continue
            seen.add(path)
            _add(facts, sf, sf.line_of_offset(m.start()), "GET", path, False, "Microsoft.AspNetCore.StaticFiles", made, conditional=_conditional(text, m.start()), anonymous=anon)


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
                    gp = (_nest_global(text) or _nest_prefix_fact(facts, sf)) if re.search(r"useGlobalPrefix\s*:\s*true", after) else ""
                else:
                    gp = ""
                if recv in groups:
                    if groups[recv] is None:
                        continue          # a group with a computed prefix: the full path is unknown
                    gp = groups[recv].strip("/")
                cond = _conditional(text, m.start())
                if lang == "c_sharp" and m.groupdict().get("ident"):
                    value = _cs_const(idx, sf, m.group("ident"))
                    if value is not None:
                        m = _Resolved(m, value)
                    elif "{0}" in "".join(t for _m, t, _i in routes) or re.search(r"\bstring\??\s+" + re.escape(m.group("ident").split(".")[-1]) + r"\b", text) \
                            or re.search(r"\b(?:MapOpenApi|MapHealthChecks)\s*\(", m.group(0)):
                        continue          # a path computed at run time (the only positional argument is the pattern): unknown
                    # else an options argument (a delegate variable): the default path
                if provider == "@nestjs/swagger":
                    routes = _nest_swagger_routes(idx, m, text[m.end():m.end() + 600])
                for method, tpl, infra in routes:
                    path = _fill(tpl, m)
                    _add(facts, sf, sf.line_of_offset(m.start()), method, ("/" + gp if gp else "") + "/" + path.strip("/"), infra, provider, made, conditional=cond)
    _django(idx, facts, made)
    _go_debug(idx, facts, made)
    _fastapi_docs(idx, facts, made)
    _flask_static(idx, facts, made)
    _swashbuckle(idx, facts, made)
    _nswag(idx, facts, made)
    _next_meta(idx, facts, made)
    _aspnet_static(idx, facts, made)
