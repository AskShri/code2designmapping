"""Repository index: deterministic file walk, language detection, tree-sitter parsing, and import
resolution (relative imports, tsconfig path aliases, Python packages, Go import paths, Java/C# types)."""
import codecs, io, json, os, re, tokenize
from collections import OrderedDict
from .model import split_lines
import tree_sitter, tree_sitter_javascript, tree_sitter_typescript, tree_sitter_python, tree_sitter_go, tree_sitter_java, tree_sitter_c_sharp

LANGS = {
    "javascript": tree_sitter.Language(tree_sitter_javascript.language()),
    "typescript": tree_sitter.Language(tree_sitter_typescript.language_typescript()),
    "tsx": tree_sitter.Language(tree_sitter_typescript.language_tsx()),
    "python": tree_sitter.Language(tree_sitter_python.language()),
    "go": tree_sitter.Language(tree_sitter_go.language()),
    "java": tree_sitter.Language(tree_sitter_java.language()),
    "c_sharp": tree_sitter.Language(tree_sitter_c_sharp.language()),
}
JS_LANGS = ("javascript", "typescript", "tsx")
EXT_LANG = {".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
            ".ts": "typescript", ".mts": "typescript", ".cts": "typescript", ".tsx": "tsx",
            ".py": "python", ".go": "go", ".java": "java", ".cs": "c_sharp"}
UNSUPPORTED_SOURCE = {".kt", ".rb", ".php", ".rs", ".scala", ".swift", ".c", ".cc", ".cpp", ".ex", ".exs", ".dart"}
IGNORE_DIRS = {"node_modules", ".git", "dist", "build", "vendor", ".next", "coverage", "__pycache__", ".venv", "venv", "env", "target", "bin", "obj",
               ".idea", ".vscode", "third_party", "site-packages", "bower_components", ".cache", "out", "migrations", "Migrations", "wwwroot", ".code2design"}
TEST_RX = re.compile(r"(^|/)(serviceWorker|registerServiceWorker|reportWebVitals|setupTests)\.[jt]sx?$"
                     r"|(^|/)(tests?|__tests__|spec|specs|e2e|fixtures?|mocks?|__mocks__|testdata|UnitTests|IntegrationTests|FunctionalTests)(/|$)"
                     r"|\.(test|spec|e2e-spec)\.[jt]sx?$|_test\.py$|(^|/)test_[^/]*\.py$|(^|/)conftest\.py$|_test\.go$|Tests?\.(java|cs)$"
                     r"|\.pb\.go$|_pb2(_grpc)?\.py$|\.g\.cs$|\.Designer\.cs$|\.min\.js$|\.bundle\.js$|(^|/)[^/]*Tests/")
CONFIG_PREFIXES = ("docker-compose", "compose.", "Dockerfile", "package.json", "schema.prisma", "serverless.yml", "requirements", "pyproject.toml", "go.mod", "pom.xml", "build.gradle",
                   "application.properties", "application.yml", "application.yaml", "appsettings.json", "ormconfig")
_parsers = {k: tree_sitter.Parser(v) for k, v in LANGS.items()}
# Browser-served JavaScript: first-party scripts under a web root and vendored UMD/webpack library builds.
# They run in the visitor's browser, not in the service, so they are reported as front-end assets.
ASSET_DIRS = {"public", "static", "assets", "www", "htdocs", "webroot", "web-root"}
SERVER_IMPORT_RX = re.compile(r"""(?:require\(\s*|from\s+|import\s+)['"](?:express|fastify|koa|@koa/router|koa-router|hono|restify|@hapi/hapi|polka|json-server|http|https|node:http|node:https|next|next/server|@nestjs/[\w-]+)['"]""")
BUNDLE_RX = re.compile(r"""typeof\s+define\s*===?\s*['"]function['"]\s*&&\s*define\.amd|['"]function['"]\s*===?\s*typeof\s+define\s*&&\s*define\.amd|webpackUniversalModuleDefinition|__webpack_require__""")
BROWSER_RX = re.compile(r"\b(?:window|document|navigator|localStorage|sessionStorage)\.|/\*\s*global\b|(?:^|[^\w$.])\$\(")


def is_frontend_asset(rel, text):
    """True for a .js/.mjs/.cjs/.jsx file that is served to browsers rather than run by the service."""
    if os.path.splitext(rel)[1].lower() not in (".js", ".mjs", ".cjs", ".jsx") or SERVER_IMPORT_RX.search(text):
        return False
    if BUNDLE_RX.search(text[:8192]):
        return True
    return bool(set(rel.split("/")[:-1]) & ASSET_DIRS) and bool(BROWSER_RX.search(text))


def glob_re(pattern):
    """Compile a path glob: '**/' matches zero or more directories, a trailing '/**' the directory and
    everything under it, '*' and '?' never cross '/', and a pattern without wildcards names a file or a
    directory with everything under it ('src' is 'src/**')."""
    p = pattern.strip()
    while p.startswith(("./", "/")):
        p = p[1:] if p.startswith("/") else p[2:]
    p = p.rstrip("/") or "**"
    if not re.search(r"[*?\[]", p):
        p += "/**"
    out, i = [], 0
    while i < len(p):
        if p.startswith("**/", i):
            out.append("(?:.*/)?"); i += 3
        elif p.startswith("/**", i) and i + 3 == len(p):
            out.append("(?:/.*)?"); i += 3
        elif p.startswith("**", i):
            out.append(".*"); i += 2
        elif p[i] == "*":
            out.append("[^/]*"); i += 1
        elif p[i] == "?":
            out.append("[^/]"); i += 1
        elif p[i] == "[" and "]" in p[i + 2:]:
            j = p.index("]", i + 2)
            body = p[i + 1:j]
            out.append("[" + ("^" + body[1:] if body.startswith("!") else body).replace("\\", "\\\\") + "]"); i = j + 1
        else:
            out.append(re.escape(p[i])); i += 1
    return re.compile("".join(out) + r"\Z")


def _decode(raw, lang):
    """Decode source bytes: BOM first, then a Python PEP 263 coding cookie, else UTF-8.
    Returns (text, codec, clean) where clean is False when bytes had to be replaced."""
    for bom, codec in ((codecs.BOM_UTF32_LE, "utf-32"), (codecs.BOM_UTF32_BE, "utf-32"), (codecs.BOM_UTF8, "utf-8-sig"),
                       (codecs.BOM_UTF16_LE, "utf-16"), (codecs.BOM_UTF16_BE, "utf-16")):
        if raw.startswith(bom):
            break
    else:
        codec = "utf-8"
        if lang == "python":
            try:
                codec = tokenize.detect_encoding(io.BytesIO(raw).readline)[0]
            except (SyntaxError, LookupError):
                codec = "utf-8"
    try:
        return raw.decode(codec), codec, True
    except (UnicodeDecodeError, LookupError):
        return raw.decode(codec if codec != "utf-8-sig" else "utf-8", errors="replace"), codec, False


def _error_ranges(root, limit=3):
    """Line ranges of the outermost ERROR / MISSING nodes of a parse tree (first `limit`)."""
    out, stack = [], [root]
    while stack and len(out) < limit:
        n = stack.pop()
        if n.type == "ERROR" or n.is_missing:
            out.append((n.start_point[0] + 1, max(n.end_point[0] + (0 if n.end_point[1] == 0 and n.end_point[0] > n.start_point[0] else 1), n.start_point[0] + 1)))
            continue
        stack.extend(c for c in reversed(n.children) if c.has_error)
    return out


class SourceFile:
    def __init__(self, root, rel, lang):
        self.path = rel
        self.lang = lang
        with open(os.path.join(root, rel), "rb") as fh:
            raw = fh.read()
        self.text, self.encoding, clean = _decode(raw, lang)
        self.decode_issue = None if clean else f"undecodable bytes ({self.encoding}); string literals may be garbled"
        self.bytes = raw if self.encoding == "utf-8" else self.text.encode("utf-8")   # tree-sitter offsets index UTF-8
        self.lines = split_lines(self.text)          # rows exactly as tree-sitter counts them
        self.tree = _parsers[lang].parse(self.bytes)
        self.parse_errors = _error_ranges(self.tree.root_node) if self.tree.root_node.has_error else []
        self.is_test = bool(TEST_RX.search(rel))
        self.imports = []          # (spec, line, local_names)
        self.bindings = {}         # local identifier -> module spec ("pkg", "./rel", "pkg:name" for Python from-imports)
        self.go_imports = {}       # Go: alias -> repo dir (None when external)
        self.package = None        # Java package / C# namespace

    def node_text(self, node):
        return self.bytes[node.start_byte:node.end_byte].decode("utf-8", errors="replace")

    def line(self, node):
        return node.start_point[0] + 1

    def end_line(self, node):
        return node.end_point[0] + 1

    def line_of_offset(self, offset):
        return self.text.count("\n", 0, offset) + 1


def walk(node):
    """Pre-order traversal of a tree-sitter node."""
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(reversed(n.children))


def strip_jsonc(text):
    """JSON with comments -> JSON: drops // and /* */ comments and trailing commas outside string
    literals; string contents (e.g. "@/*", "**/*.ts", "a//b") are copied verbatim."""
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            out.append(text[i:j + 1]); i = j + 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            out.append(" "); i = n if j < 0 else j + 2
        elif c == ",":
            j = i + 1
            while j < n:                       # skip whitespace and comments to the next significant char
                if text[j].isspace():
                    j += 1
                elif text.startswith("//", j):
                    k = text.find("\n", j); j = n if k < 0 else k
                elif text.startswith("/*", j):
                    k = text.find("*/", j + 2); j = n if k < 0 else k + 2
                else:
                    break
            if j >= n or text[j] not in "}]":
                out.append(c)
            i += 1
        else:
            out.append(c); i += 1
    return "".join(out)


def _load_jsonc(path):
    """Parsed JSONC document, None when the file is missing, False when it exists but does not parse."""
    try:
        text = open(path, encoding="utf-8-sig", errors="replace").read()
    except OSError:
        return None
    try:
        return json.loads(strip_jsonc(text))
    except ValueError:
        return False


class RepoIndex:
    def __init__(self, root, include=None, exclude=None):
        self.root = os.path.abspath(root)
        self.files = OrderedDict()      # rel path -> SourceFile, in sorted order
        self.unsupported = []           # (rel, reason)
        self.config_files = []
        self.k8s_files = []
        self.tf_files = []
        self.counts = {}
        self.include = list(include or ["**"])
        self.exclude = list(exclude or [])
        self._inc_rx = [(p, glob_re(p)) for p in self.include]
        self._exc_rx = [(p, glob_re(p)) for p in self.exclude]
        self.pattern_hits = {("include", p): 0 for p in self.include if p != "**"}
        self.pattern_hits.update({("exclude", p): 0 for p in self.exclude})
        self.types = {}                 # (lang, simple type name) -> sorted [files]   (Java / C# / TS classes)
        self._tsconfigs = {}            # dir -> (baseUrl dir, [(pattern, [targets])]) or None
        self._go_dirs = None
        self._scan()
        # (kind, pattern) of every --include / --exclude pattern that matched no file
        self.scope_misses = sorted(k for k, n in self.pattern_hits.items() if n == 0)
        self.config_files = sorted(set(self.config_files))
        self.k8s_files = sorted(set(self.k8s_files))
        self.tf_files = sorted(set(self.tf_files))
        for sf in self.files.values():
            self._index_imports(sf)
        self._index_types()

    # ------------------------------------------------------------ scan
    def _wanted(self, rel, descriptor=False):
        """Scope test. Deployment descriptors and manifests describe how the included code is deployed,
        so --include does not drop them; --exclude applies to every file."""
        for p, rx in self._exc_rx:
            if rx.match(rel):
                self.pattern_hits[("exclude", p)] += 1
                return False
        hit = False
        for p, rx in self._inc_rx:
            if p == "**" or rx.match(rel):
                hit = True
                if p != "**":
                    self.pattern_hits[("include", p)] += 1
        return hit or descriptor

    def _scan(self):
        for dirpath, dirnames, filenames in os.walk(self.root):
            dirnames[:] = sorted(d for d in dirnames if d not in IGNORE_DIRS and (not d.startswith(".") or d in (".github",)))
            for fn in sorted(filenames):
                rel = os.path.relpath(os.path.join(dirpath, fn), self.root).replace(os.sep, "/")
                ext = os.path.splitext(fn)[1].lower()
                if not self._wanted(rel, descriptor=ext not in EXT_LANG and ext not in UNSUPPORTED_SOURCE):
                    continue
                full = os.path.join(self.root, rel)
                if fn.startswith(CONFIG_PREFIXES) or fn.endswith((".prisma", ".csproj")) or (fn.startswith(".env") and not fn.endswith(".d.ts")):
                    self.config_files.append(rel)
                if ext == ".tf":
                    if not rel.startswith(".github/"):     # CI scaffolding is not the system's deployment
                        self.tf_files.append(rel)
                    continue
                if ext in (".yml", ".yaml"):
                    if not fn.startswith(("docker-compose", "compose", "application")):
                        try:
                            with open(full, "r", encoding="utf-8", errors="replace") as fh:
                                head = fh.read(6000)
                            if re.search(r"^kind:\s*(Deployment|Service|StatefulSet|DaemonSet|Ingress|Job|CronJob)\b", head, re.M):
                                self.k8s_files.append(rel)
                        except OSError:
                            pass
                    continue
                if ext in EXT_LANG:
                    if fn.endswith(".d.ts"):
                        continue
                    try:
                        if os.path.getsize(full) > 1_500_000:
                            self.unsupported.append((rel, "file too large")); continue
                        if ext in (".js", ".mjs", ".cjs", ".jsx"):
                            with open(full, "rb") as fh:
                                head = fh.read().decode("utf-8", errors="replace")
                            if not TEST_RX.search(rel) and is_frontend_asset(rel, head):
                                self.unsupported.append((rel, "front-end asset, not analyzed")); continue
                        sf = SourceFile(self.root, rel, EXT_LANG[ext])
                    except Exception as e:  # noqa: BLE001 - unreadable file is a coverage gap, not a crash
                        self.unsupported.append((rel, f"unreadable: {type(e).__name__}")); continue
                    if sf.decode_issue and not sf.is_test:
                        self.unsupported.append((rel, sf.decode_issue))
                    if sf.parse_errors and not sf.is_test:
                        spans = ", ".join(f"{a}-{b}" if b > a else str(a) for a, b in sf.parse_errors)
                        self.unsupported.append((rel, f"syntax errors at lines {spans} ({rel}); code in these regions may be missing"))
                    self.files[rel] = sf
                    self.counts[sf.lang] = self.counts.get(sf.lang, 0) + 1
                elif ext in UNSUPPORTED_SOURCE:
                    self.unsupported.append((rel, f"no recognizer for {ext}"))

    # ------------------------------------------------------------ imports
    def _index_imports(self, sf):
        if sf.lang == "python":
            self._py_imports(sf)
        elif sf.lang in JS_LANGS:
            self._js_imports(sf)
        elif sf.lang == "go":
            self._go_imports(sf)
        elif sf.lang == "java":
            m = re.search(r"^\s*package\s+([\w.]+)\s*;", sf.text, re.M); sf.package = m.group(1) if m else None
            for m in re.finditer(r"^\s*import\s+(?:static\s+)?([\w.]+)\s*;", sf.text, re.M):
                spec = m.group(1); sf.imports.append((spec, sf.line_of_offset(m.start()), [spec.split(".")[-1]])); sf.bindings[spec.split(".")[-1]] = spec
        elif sf.lang == "c_sharp":
            m = re.search(r"^\s*namespace\s+([\w.]+)", sf.text, re.M); sf.package = m.group(1) if m else None
            for m in re.finditer(r"^\s*(?:global\s+)?using\s+(?:static\s+)?([\w.]+)\s*;", sf.text, re.M):
                sf.imports.append((m.group(1), sf.line_of_offset(m.start()), []))

    def _js_imports(self, sf):
        for n in walk(sf.tree.root_node):
            if n.type == "import_statement":
                src = n.child_by_field_name("source")
                if src is None:
                    continue
                spec = sf.node_text(src).strip("'\"`")
                names = []
                for c in walk(n):
                    if c.type == "identifier" and c.parent is not None and c.parent.type in ("import_clause", "namespace_import"):
                        names.append(sf.node_text(c))
                    elif c.type == "import_specifier":
                        alias = c.child_by_field_name("alias") or c.child_by_field_name("name")
                        if alias is not None:
                            names.append(sf.node_text(alias))
                names = sorted(set(names))
                sf.imports.append((spec, sf.line(n), names))
                for nm in names:
                    sf.bindings[nm] = spec
            elif n.type == "call_expression":
                fn = n.child_by_field_name("function"); args = n.child_by_field_name("arguments")
                if fn is None or args is None or sf.node_text(fn) != "require" or not args.named_child_count:
                    continue
                a0 = args.named_children[0]
                if a0.type not in ("string", "template_string"):
                    continue
                spec = sf.node_text(a0).strip("'\"`")
                names = []
                p = n.parent
                while p is not None and p.type in ("member_expression", "call_expression", "parenthesized_expression", "await_expression"):
                    p = p.parent
                if p is not None and p.type == "variable_declarator":
                    nm = p.child_by_field_name("name")
                    if nm is not None and nm.type == "identifier":
                        names.append(sf.node_text(nm))
                    elif nm is not None:
                        names += [sf.node_text(c) for c in walk(nm) if c.type in ("shorthand_property_identifier_pattern", "identifier")]
                names = sorted(set(names))
                sf.imports.append((spec, sf.line(n), names))
                for nm in names:
                    sf.bindings[nm] = spec

    def _py_imports(self, sf):
        for n in walk(sf.tree.root_node):
            if n.type == "import_statement":
                for c in n.named_children:
                    if c.type == "dotted_name":
                        spec = sf.node_text(c); local = spec.split(".")[0]
                        sf.imports.append((spec, sf.line(n), [local])); sf.bindings[local] = spec if "." not in spec else local
                        sf.bindings.setdefault(spec, spec)
                    elif c.type == "aliased_import":
                        nm = c.child_by_field_name("name"); al = c.child_by_field_name("alias")
                        spec = sf.node_text(nm); local = sf.node_text(al) if al is not None else spec.split(".")[0]
                        sf.imports.append((spec, sf.line(n), [local])); sf.bindings[local] = spec
            elif n.type == "import_from_statement":
                mod = n.child_by_field_name("module_name")
                spec = sf.node_text(mod) if mod is not None else "."
                names = []
                for c in n.named_children[1:]:
                    if c.type == "dotted_name":
                        names.append((sf.node_text(c), sf.node_text(c)))
                    elif c.type == "aliased_import":
                        nm = c.child_by_field_name("name"); al = c.child_by_field_name("alias")
                        names.append((sf.node_text(nm), sf.node_text(al) if al is not None else sf.node_text(nm)))
                sf.imports.append((spec, sf.line(n), [local for _, local in names]))
                for orig, local in names:
                    sf.bindings[local] = spec + ":" + orig

    def _go_import_dir(self, path):
        """Repo directory of a Go import path, None when external. Under a go.mod the import path of a
        package is the module path + "/" + its directory relative to that go.mod (the module path itself
        is the module root); outside any go.mod (GOPATH layout) the longest repo dir that is a suffix."""
        if getattr(self, "_go_pkg_paths", None) is None:
            self._go_pkg_paths, self._go_loose = {}, []
            mods = {}
            for d in self._go_dirs:
                cur = d
                while True:
                    if cur not in mods:
                        mods[cur] = None
                        try:
                            with open(os.path.join(self.root, cur, "go.mod"), encoding="utf-8", errors="replace") as fh:
                                m = re.search(r"^\s*module\s+\"?([^\s\"]+)", fh.read(), re.M)
                            mods[cur] = m.group(1) if m else None
                        except OSError:
                            pass
                    if mods[cur] is not None:
                        rel = d[len(cur):].lstrip("/") if cur else d
                        self._go_pkg_paths[mods[cur] + ("/" + rel if rel else "")] = d
                        break
                    if not cur:
                        if d:
                            self._go_loose.append(d)
                        break
                    cur = os.path.dirname(cur)
        if path in self._go_pkg_paths:
            return self._go_pkg_paths[path]
        best = None
        for d in self._go_loose:
            if path == d or path.endswith("/" + d):
                if best is None or len(d) > len(best):
                    best = d
        return best

    def _go_imports(self, sf):
        if self._go_dirs is None:
            self._go_dirs = sorted({os.path.dirname(p) for p in self.files if p.endswith(".go")} | set())
        m = re.search(r"^\s*package\s+(\w+)", sf.text, re.M); sf.package = m.group(1) if m else None
        for m in re.finditer(r"^\s*(?:import\s+)?(?:([\w.]+)\s+)?\"([^\"]+)\"\s*$", sf.text, re.M):
            alias, path = m.group(1), m.group(2)
            if "/" not in path and "." not in path and not alias:
                local = path
            else:
                # unaliased: the package name, by convention the last element without a major-version
                # element (/v2) and without a go- prefix or -go / .go suffix (rollbar-go -> rollbar)
                segs = path.split("/")
                last = segs[-2] if len(segs) > 1 and re.fullmatch(r"v\d+", segs[-1]) else segs[-1]
                local = alias or re.sub(r"^go-|[-.]go$|\.v\d+$", "", last) or last
            sf.go_imports[local] = self._go_import_dir(path)
            sf.imports.append((path, sf.line_of_offset(m.start(2)), [local]))
            sf.bindings[local] = path

    def _index_types(self):
        rx = {"java": re.compile(r"\b(?:class|interface|record|enum)\s+(\w+)"),
              "c_sharp": re.compile(r"\b(?:class|interface|record|struct)\s+(\w+)"),
              "typescript": re.compile(r"\b(?:class|interface)\s+(\w+)"), "tsx": re.compile(r"\b(?:class|interface)\s+(\w+)")}
        for sf in self.files.values():
            r = rx.get(sf.lang)
            if not r:
                continue
            lang = "typescript" if sf.lang == "tsx" else sf.lang
            for m in r.finditer(sf.text):
                self.types.setdefault((lang, m.group(1)), [])
                if sf.path not in self.types[(lang, m.group(1))]:
                    self.types[(lang, m.group(1))].append(sf.path)

    # ------------------------------------------------------------ resolution
    def resolve(self, sf, spec):
        """Resolve an import spec to a repo-relative source file, or None for external packages."""
        if spec is None:
            return None
        if sf.lang == "python":
            return self.resolve_symbol(sf, spec)[0]
        if sf.lang not in JS_LANGS:
            return None
        if spec.startswith("."):
            return self._js_candidates(os.path.normpath(os.path.join(os.path.dirname(sf.path), spec)).replace(os.sep, "/"))
        return self._resolve_ts_alias(sf, spec)

    def _js_candidates(self, base):
        base = base.lstrip("./") if base.startswith("./") else base
        if base.endswith(".js") and base[:-3] + ".ts" in self.files:
            return base[:-3] + ".ts"
        cands = [base] + [base + e for e in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")] + [base + "/index" + e for e in (".ts", ".tsx", ".js", ".jsx", ".mjs")]
        for c in cands:
            if c in self.files:
                return c
        return None

    def _tsconfig_for(self, d):
        if d in self._tsconfigs:
            return self._tsconfigs[d]
        cfg = None
        for name in ("tsconfig.json", "jsconfig.json"):
            doc = _load_jsonc(os.path.join(self.root, d, name))
            if doc is False:
                rel = os.path.normpath(os.path.join(d, name)).replace(os.sep, "/")
                if (rel, "could not be parsed; its path aliases are not resolved") not in self.unsupported:
                    self.unsupported.append((rel, "could not be parsed; its path aliases are not resolved"))
            if isinstance(doc, dict):
                co = doc.get("compilerOptions") or {}
                if "baseUrl" in co or "paths" in co:
                    base = os.path.normpath(os.path.join(d, co.get("baseUrl", "."))).replace(os.sep, "/")
                    cfg = ("" if base == "." else base, sorted((k, list(v)) for k, v in (co.get("paths") or {}).items() if isinstance(v, list)), "baseUrl" in co)
                    break
        if cfg is None and d not in ("", "."):
            cfg = self._tsconfig_for(os.path.dirname(d))
        self._tsconfigs[d] = cfg
        return cfg

    def _resolve_ts_alias(self, sf, spec):
        cfg = self._tsconfig_for(os.path.dirname(sf.path))
        if not cfg:
            return None
        base, paths, has_base = cfg
        for pattern, targets in paths:
            if "*" in pattern:
                pre, post = pattern.split("*", 1)
                if spec.startswith(pre) and spec.endswith(post) and len(spec) >= len(pre) + len(post):
                    star = spec[len(pre):len(spec) - len(post)] if post else spec[len(pre):]
                    for t in targets:
                        hit = self._js_candidates(os.path.normpath(os.path.join(base, t.replace("*", star))).replace(os.sep, "/"))
                        if hit:
                            return hit
            elif spec == pattern:
                for t in targets:
                    hit = self._js_candidates(os.path.normpath(os.path.join(base, t)).replace(os.sep, "/"))
                    if hit:
                        return hit
        if has_base:
            return self._js_candidates(os.path.normpath(os.path.join(base, spec)).replace(os.sep, "/"))
        return None

    def resolve_symbol(self, sf, spec):
        """Python: resolve a binding spec ("pkg.mod" or "pkg.mod:name") to (file, symbol or None).
        `from pkg import mod` resolves to the submodule file when one exists."""
        if spec is None:
            return (None, None)
        mod, _, name = spec.partition(":")
        base = self._py_module(sf, mod)
        if name:
            sub = self._py_module(sf, (mod.rstrip(".") + "." + name) if not mod.endswith(".") else mod + name)
            if sub:
                return (sub, None)
            return (base, name) if base else (None, None)
        return (base, None)

    def _py_module(self, sf, mod):
        if mod.startswith("."):
            dots = len(mod) - len(mod.lstrip("."))
            d = os.path.dirname(sf.path)
            for _ in range(dots - 1):
                d = os.path.dirname(d)
            rest = mod.lstrip(".")
            bases = [os.path.normpath(os.path.join(d, *rest.split("."))).replace(os.sep, "/") if rest else (d or ".")]
        else:
            parts = mod.split(".")
            roots = [""]
            d = os.path.dirname(sf.path)
            while d:
                roots.append(d); d = os.path.dirname(d)
            roots += ["src", "app"]
            bases = [os.path.normpath(os.path.join(r, *parts)).replace(os.sep, "/") for r in roots]
        for b in bases:
            for c in (b + ".py", b + "/__init__.py"):
                c = c.lstrip("./") if c.startswith("./") else c
                if c in self.files:
                    return c
        return None

    def type_file(self, sf, type_name):
        """Java / C# / TS: the file declaring a type, preferring an explicit import, then the same directory."""
        lang = "typescript" if sf.lang in JS_LANGS else sf.lang
        if sf.lang in JS_LANGS and type_name in sf.bindings:
            hit = self.resolve(sf, sf.bindings[type_name])
            if hit:
                return hit
        files = self.types.get((lang, type_name)) or []
        if not files:
            return None
        if sf.path in files:
            return sf.path
        d = os.path.dirname(sf.path)
        same = [f for f in files if os.path.dirname(f) == d]
        if same:
            return same[0]
        if sf.lang == "java" and type_name in sf.bindings:
            want = sf.bindings[type_name].replace(".", "/") + ".java"
            for f in files:
                if f.endswith(want):
                    return f
        return sorted(files, key=lambda f: (-len(os.path.commonprefix([f, sf.path])), f))[0]
