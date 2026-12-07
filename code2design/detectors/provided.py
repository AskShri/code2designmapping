"""Provided routes: HTTP routes whose handler is framework or library code and that exist because the
application enabled them (a mapping call, a URL include, a file the framework maps to a URL).
Each one is an entry point with `provided_by` set and no application handler. Routes that only serve
documentation, health or metadata are infrastructure; admin sites and API roots are regular entry points."""
import re
from ..model import evidence

DET = "provided"

# (language, regex, [(method, path template, infrastructure)], provider). {0} is the first captured path.
RULES = [
    ("c_sharp", r"\.MapHealthChecks\(\s*\"([^\"]+)\"", [("GET", "{0}", True)], "Microsoft.AspNetCore.Diagnostics.HealthChecks"),
    ("c_sharp", r"\.MapOpenApi\(\s*(?:\"([^\"]+)\")?\s*\)", [("GET", "{0|/openapi/v1.json}", True)], "Microsoft.AspNetCore.OpenApi"),
    ("c_sharp", r"\.MapScalarApiReference\(\s*(?:\"([^\"]+)\")?", [("GET", "{0|/scalar}", True), ("GET", "{0|/scalar}/{documentName}", True)], "Scalar.AspNetCore"),
    ("typescript", r"SwaggerModule\.setup\(\s*['\"`]([^'\"`]+)['\"`]", [("GET", "{0}", True)], "@nestjs/swagger"),
]


def _fill(tpl, m):
    def rep(mm):
        group, _, default = mm.group(1).partition("|")
        v = m.group(int(group) + 1) if m.lastindex and m.lastindex >= int(group) + 1 else None
        return v if v else default
    return re.sub(r"\{(\d+(?:\|[^}]*)?)\}", rep, tpl)


def _router(facts, sf, made):
    if sf.path not in made:
        facts.add("router", DET, evidence(sf, 1, None, DET), file=sf.path, local="<provided>", own_prefix="", root=True, no_global_prefix=True)
        made.add(sf.path)


def _add(facts, sf, line, method, path, infra, provider, made, controls=()):
    _router(facts, sf, made)
    path = "/" + path.strip("/") if path.strip("/") else "/"
    facts.add("entry_point", DET, evidence(sf, line, None, DET), file=sf.path, protocol="http", method=method, path=path, router="<provided>",
              route_controls=list(controls), handler_scope="provided", provided_by=provider, infrastructure=infra)


def _django(idx, facts, made):
    roots = {r["file"] for r in facts.by_kind("router") if r.get("root") and r.get("detector") != DET}
    for sf in sorted((f for f in idx.files.values() if f.lang == "python" and f.path.endswith("urls.py") and f.path in roots), key=lambda f: f.path):
        for m in re.finditer(r"(?:url|re_path|path)\(\s*r?['\"]\^?([^'\"$]*)\$?['\"]\s*,\s*admin\.site\.urls", sf.text):
            line = sf.line_of_offset(m.start())
            pre = "/" + m.group(1).strip("/")
            # the admin index and every model page require a staff session; the login page is public
            cid = facts.add("control", DET, evidence(sf, line, None, DET), file=sf.path, control_kind="authn", name="django admin staff session", scope="route")
            _add(facts, sf, line, "ANY", pre, False, "django.contrib.admin", made, [cid])
            _add(facts, sf, line, "ANY", pre + "/login", False, "django.contrib.admin", made)
        for m in re.finditer(r"(?:url|re_path|path)\(\s*r?['\"]\^?([^'\"$]*)['\"]\s*,\s*include\(\s*['\"]([\w.]+)['\"]", sf.text):
            mod = m.group(2).replace(".", "/") + ".py"
            tf = next((f for f in idx.files.values() if f.path.endswith(mod)), None)
            if tf is not None and re.search(r"\bDefaultRouter\(", tf.text) and re.search(r"\burlpatterns\s*\+?=.*router\.urls|include\(\s*router\.urls", tf.text, re.S):
                _add(facts, sf, sf.line_of_offset(m.start()), "GET", "/" + m.group(1).strip("/"), False, "djangorestframework DefaultRouter", made)
                break


def _next_meta(idx, facts, made):
    """Next.js app router metadata files: app/robots.ts and app/sitemap.ts are served as /robots.txt and /sitemap.xml."""
    for sf in sorted(idx.files.values(), key=lambda f: f.path):
        m = re.match(r"^(?:src/)?app/(robots|sitemap)\.(?:ts|js|tsx|jsx)$", sf.path)
        if m:
            _add(facts, sf, 1, "GET", "/robots.txt" if m.group(1) == "robots" else "/sitemap.xml", True, "next (metadata file)", made)


def run(idx, facts):
    made = set()
    for sf in sorted(idx.files.values(), key=lambda f: f.path):
        for lang, rx, routes, provider in RULES:
            if sf.lang != lang and not (lang == "typescript" and sf.lang in ("javascript", "tsx")):
                continue
            for m in re.finditer(rx, sf.text):
                for method, tpl, infra in routes:
                    _add(facts, sf, sf.line_of_offset(m.start()), method, _fill(tpl, m), infra, provider, made)
    _django(idx, facts, made)
    _next_meta(idx, facts, made)
