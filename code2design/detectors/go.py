"""Go detector: net/http, gorilla/mux, gin, echo, chi, fiber routing with route groups (including
groups passed to register functions and methods in other packages), sub-routers mounted with chi Mount,
net/http Handle(+StripPrefix) and gorilla PathPrefix().Handler, routers built by project factory functions,
middleware as ordered controls (Use, Group arguments, chi With, route arguments; echo's handler-first order),
gRPC servers and clients with env-mapped addresses, database/sql, sqlx and pgx, GORM models and table
resolution, squirrel/goqu builders, go-redis, MongoDB, RabbitMQ and NATS consumers (split per key of a
map[string]<handler> dispatch table, names traced through constructors and env-tagged config), gRPC interceptors,
library-provided metrics and reflection endpoints, outbound HTTP with env-resolved base URLs, secrets and weaknesses.
Line-oriented with function scopes; call arguments are read with a balanced scan (strings, runes and comments
aware), so calls may span lines. Router variables declared with := inside a function are local to it.
Coverage statement: literal or constant paths; a GORM call whose model type cannot be traced reports an
unresolved table; a chi Mount whose sub-router cannot be resolved reports an unresolved fact."""
import os, re
from ..model import classify_control, is_secret_name, evidence
from .common import manifest_engine, sql_operation, sql_table, sql_tables, host_of_url, is_local, grpc_service_name

DET = "go@0.5"
AMQP_LIBS = ("github.com/streadway/amqp", "github.com/rabbitmq/amqp091-go")
BUILDER_LIBS = ("github.com/Masterminds/squirrel", "github.com/doug-martin/goqu")
NATS_LIBS = ("github.com/nats-io/nats.go", "github.com/nats-io/nats.go/jetstream")
STORE_IMPORTS = [("github.com/go-redis/redis", "redis"), ("github.com/redis/go-redis", "redis"), ("github.com/gomodule/redigo", "redis"), ("go.mongodb.org/mongo-driver", "mongodb"), ("github.com/jackc/pgx", "postgres"),
                 ("github.com/lib/pq", "postgres"), ("gorm.io/driver/postgres", "postgres"), ("gorm.io/driver/mysql", "mysql"), ("github.com/go-sql-driver/mysql", "mysql"), ("gorm.io/driver/sqlite", "sqlite"),
                 ("github.com/mattn/go-sqlite3", "sqlite"), ("github.com/glebarez/sqlite", "sqlite"), ("gorm.io/driver/sqlserver", "mssql"), ("cloud.google.com/go/storage", "gcs"), ("github.com/aws/aws-sdk-go-v2/service/s3", "s3"),
                 ("github.com/aws/aws-sdk-go/service/s3", "s3"), ("github.com/aws/aws-sdk-go-v2/service/dynamodb", "dynamodb"), ("github.com/segmentio/kafka-go", "kafka"), ("github.com/IBM/sarama", "kafka"),
                 ("github.com/Shopify/sarama", "kafka"), ("github.com/streadway/amqp", "rabbitmq"), ("github.com/rabbitmq/amqp091-go", "rabbitmq"), ("github.com/nats-io/nats.go", "nats"),("github.com/elastic/go-elasticsearch", "elasticsearch"),
                 ("cloud.google.com/go/alloydbconn", "postgres"), ("gorm.io/gorm", "sql"), ("github.com/jinzhu/gorm", "sql"), ("github.com/jmoiron/sqlx", "sql"), ("database/sql", "sql")]
SDK_IMPORTS = [("github.com/stripe/stripe-go", ("Stripe API", "api.stripe.com", "system")), ("cloud.google.com/go/profiler", ("Google Cloud Profiler", None, "system")), ("go.opentelemetry.io/otel/exporters/otlp", ("OTLP collector", None, "system")),
               ("github.com/sendgrid/sendgrid-go", ("SendGrid API", "api.sendgrid.com", "system")), ("github.com/sashabaranov/go-openai", ("OpenAI API", "api.openai.com", "llm_api")),
               ("github.com/anthropics/anthropic-sdk-go", ("Anthropic API", "api.anthropic.com", "llm_api")), ("cloud.google.com/go/vertexai", ("Google Vertex AI", None, "llm_api")),
               ("github.com/google/generative-ai-go", ("Google Gemini API", "generativelanguage.googleapis.com", "llm_api")), ("github.com/twilio/twilio-go", ("Twilio API", "api.twilio.com", "system"))]
ROUTER_TYPES = re.compile(r"\*?(gin\.RouterGroup|gin\.Engine|gin\.IRouter|gin\.IRoutes|mux\.Router|chi\.Router|chi\.Mux|echo\.Group|echo\.Echo|fiber\.Router|fiber\.App|http\.ServeMux)")
CTORS = r"(gin\.Default|gin\.New|mux\.NewRouter|chi\.NewRouter|chi\.NewMux|echo\.New|fiber\.New|http\.NewServeMux)\("
APP_CTOR = re.compile(r"\b(\w+)\s*:?=\s*" + CTORS)
WEB_IMPORTS = re.compile(r"\"(net/http|github.com/gorilla/mux|github.com/gin-gonic/gin|github.com/labstack/echo[\w/]*|github.com/go-chi/chi[\w/]*|github.com/gofiber/fiber[\w/]*)\"")
GROUP_RX = re.compile(r"\b(\w+)\s*:?=\s*(\w+)\.(?:Group\(\s*(?:\"([^\"]*)\"|(?=[A-Za-z_][\w.]*\s*[,)]))|PathPrefix\(\s*\"([^\"]*)\"\s*\)\.Subrouter\(|Route\(\s*\"([^\"]*)\")")
ROUTE_RX = re.compile(r"\b(\w+)\.(HandleFunc|Handle|GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|Any|Get|Post|Put|Patch|Delete|Head|Options|All|Add)\(\s*(?:\w+\s*\+\s*)?\"([^\"]*)\"\s*,\s*(.+)$")
GORM_OPS = {"First": "read", "Find": "read", "Take": "read", "Last": "read", "Count": "read", "Pluck": "read", "Scan": "read", "Preload": "read", "Association": "read", "Row": "read", "Rows": "read",
            "Save": "write", "Create": "write", "Delete": "write", "Update": "write", "Updates": "write", "FirstOrCreate": "write", "UpdateColumn": "write", "CreateInBatches": "write", "AutoMigrate": None}
SQL_METHODS = r"(?:(?:Must)?(?:QueryRow|Query|Exec|Get|Select|NamedExec|NamedQuery)x?(?:Context)?|Raw)"
CTX_ARG = r"(?:[\w.]+(?:\((?:[^()]|\([^()]*\))*\))?,\s*)?"     # ctx, r.Context(), context.WithValue(r.Context(), "k", v)
SQL_KW = re.compile(r"\b(SELECT|INSERT|UPDATE|DELETE)\b", re.I)
VERBS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}


def _ev(sf, s, e=None):
    return evidence(sf, s, e, DET)


# ------------------------------------------------------------------ balanced scanning (strings, runes, comments aware)
_PAIRS = {"(": ")", "[": "]", "{": "}"}


def _skip(text, i):
    """Index just past a string, rune, raw string or comment starting at text[i]; None if none starts there."""
    c = text[i]
    if c in "\"'":
        j = i + 1
        while j < len(text) and text[j] not in (c, "\n"):
            j += 2 if text[j] == "\\" else 1
        return j + 1
    if c == "`":
        j = text.find("`", i + 1)
        return len(text) if j < 0 else j + 1
    if text.startswith("//", i):
        j = text.find("\n", i)
        return len(text) if j < 0 else j
    if text.startswith("/*", i):
        j = text.find("*/", i + 2)
        return len(text) if j < 0 else j + 2
    return None


def _match_close(text, i, limit=200000):
    """Index of the bracket that closes text[i] ("(", "[" or "{"); None when it never closes."""
    stack, j, end = [], i, min(len(text), i + limit)
    while j < end:
        k = _skip(text, j)
        if k is not None:
            j = k
            continue
        c = text[j]
        if c in _PAIRS:
            stack.append(_PAIRS[c])
        elif c in ")]}":
            if not stack or stack.pop() != c:
                return None
            if not stack:
                return j
        j += 1
    return None


def _no_comments(s):
    out, j = [], 0
    while j < len(s):
        k = _skip(s, j)
        if k is not None:
            if s[j] not in "/":
                out.append(s[j:k])
            j = k
            continue
        out.append(s[j]); j += 1
    return "".join(out)


def _split_top(s, base=0):
    """Top-level comma-separated parts of s as [(absolute offset, text)], comments dropped, empties removed."""
    out, depth, cur, j = [], 0, 0, 0
    while j <= len(s):
        if j == len(s) or (s[j] == "," and depth == 0):
            part = s[cur:j]
            txt = _no_comments(part).strip()
            if txt:
                out.append((base + cur + len(part) - len(part.lstrip()), txt))
            cur = j + 1; j += 1
            continue
        k = _skip(s, j)
        if k is not None:
            j = k
            continue
        depth += s[j] in "([{"; depth -= s[j] in ")]}"
        j += 1
    return out


def _call_args(text, open_idx):
    """([(offset, arg text)], index of the closing paren) for the call whose "(" is at open_idx, or (None, None)."""
    close = _match_close(text, open_idx)
    if close is None:
        return None, None
    return _split_top(text[open_idx + 1:close], open_idx + 1), close


# names whose meaning is carried by the package or receiver: jwtware.New(..), echojwt.WithConfig(..), cors.Default()
_CTOR_NAMES = {"New", "NewWithConfig", "WithConfig", "Middleware", "Handler", "HandlerFunc", "Default", "Config"}


def _mw_kind(arg, imports=(), depth=0):
    """(control kind, name, conditional) for one middleware argument, or None. One rule for Group(..), Use(..),
    chi With(..) and route-level middleware arguments."""
    a = _no_comments(arg).strip().lstrip("&")
    m = re.match(r"[A-Za-z_][\w.]*", a)
    if not m or m.group(0) in ("func", "nil"):
        return None
    nm = m.group(0).rstrip(".")
    rest = a[m.end():].lstrip()
    inner = ""
    if rest.startswith("("):
        close = _match_close(rest, 0)
        inner = rest[1:close] if close is not None else rest[1:]
    parts = nm.split(".")
    pk = classify_control(parts[-2]) if len(parts) > 1 else None
    if pk and (parts[-1] in _CTOR_NAMES or (parts[-2] in imports and pk != "authn")):
        kind = classify_control(parts[-2], inner)       # csrf.Protect(..) is csrf, basicauth.New(..) is authn
    else:
        kind = classify_control(parts[-1], inner)
    if not kind and depth == 0 and inner and re.search(r"(?i)wrap|adapt", parts[-1]):
        sub = _split_top(inner)
        return _mw_kind(sub[0][1], imports, 1) if sub else None
    if not kind:
        return None
    return kind, nm, bool(re.search(r"\bSkipper\s*:", inner))


def _env_for(text, var, depth=0):
    """mustMapEnv(&svc.cartSvcAddr, "CART_SERVICE_ADDR"), x := os.Getenv("X"), a struct literal key baseURL: os.Getenv("X")
    or x := fmt.Sprintf(.., os.Getenv("X")) -> env var name for a variable."""
    if not var or depth > 4:
        return None
    base = var.split(".")[-1]
    m = re.search(r"mustMapEnv\(&[\w.]*\b" + re.escape(base) + r"\s*,\s*\"([A-Z0-9_]+)\"", text) or \
        re.search(r"\b" + re.escape(base) + r"\s*(?::|:?=)\s*(?:fmt\.Sprintf\([^\n]*?)?os\.Getenv\(\s*\"([A-Z0-9_]+)\"", text)
    if m:
        return m.group(1)
    m = re.search(r"&[\w.]*\b" + re.escape(base) + r"\s*,\s*([\w.]+Addr)\b", text)   # conn created from an address variable
    return _env_for(text, m.group(1), depth + 1) if m and m.group(1).split(".")[-1] != base else None


def _env_through_callers(text, var, func):
    """`func connect(ctx, conn, addr string) { grpc.NewClient(addr) }`: the env var behind the argument
    the callers of `func` (the function that holds the call) pass, when every caller's argument comes from the same one."""
    if not re.match(r"^\w+$", var or "") or not func:
        return None
    for m in re.finditer(r"^func\s+(?:\([^)]*\)\s*)?(\w+)\(([^)]*)\)", text, re.M):
        if m.group(1) != func:
            continue
        names = [p.strip().split(" ")[0] for p in m.group(2).split(",")]
        if var not in names:
            continue
        pos, envs = names.index(var), set()
        for c in re.finditer(r"(?<!func )\b" + re.escape(m.group(1)) + r"\(([^()]*(?:\([^()]*\)[^()]*)*)\)", text):
            if text[max(0, c.start() - 5):c.start()] == "func ":
                continue
            args = [a.strip() for a in c.group(1).split(",")]
            if len(args) != len(names) or args == names:
                continue
            direct = re.fullmatch(r"os\.Getenv\(\s*\"([A-Z0-9_]+)\"\s*\)", args[pos])
            envs.add(direct.group(1) if direct else _env_for(text, args[pos]))
        if len(envs) == 1 and None not in envs:
            return envs.pop()
    return None


def _dial_env(text, pkg_text, arg, fh):
    """The env var behind a dial argument, looked up where the argument is bound: a parameter of the enclosing
    function through its callers, a local variable in that function's body; only other names (fields,
    package-level variables) across the package, never through another function's same-named local."""
    if fh is not None and re.fullmatch(r"\w+", arg):
        params = [p.strip().split(" ")[0] for p in fh.group(4).split(",") if p.strip()]
        if arg in params:
            return _env_through_callers(pkg_text, arg, fh.group(3))
        nxt = _FUNC_HDR.search(text, fh.end())
        body = text[fh.start():nxt.start() if nxt else len(text)]
        if re.search(r"\b" + re.escape(arg) + r"\s*(?:,\s*\w+\s*)?:=|\bvar\s+" + re.escape(arg) + r"\b", body):
            return _env_for(body, arg)
    return _env_for(pkg_text, arg) or _env_through_callers(pkg_text, arg, fh.group(3) if fh else None)


_FUNC_HDR = re.compile(r"^func\s+(?:\(\s*(?:(\w+)\s+)?\*?(\w+)(?:\[[^\]]*\])?\s*\)\s*)?(\w+)\(([^)]*)\)\s*([^{\n]*)\{", re.M)


class _Repo:
    def __init__(self, idx):
        self.idx = idx
        self._env_values = None
        self.consumers = []      # message consumers found per file, emitted once the whole repository is read
        self.files = [sf for sf in idx.files.values() if sf.lang == "go" and not sf.is_test]
        self.by_path = {sf.path: sf for sf in self.files}
        self.pkg_text = {}
        self.dir_imports = {}
        for sf in self.files:
            self.pkg_text.setdefault(os.path.dirname(sf.path), []).append(sf.text)
            self.dir_imports.setdefault(os.path.dirname(sf.path), {}).update(sf.go_imports)
        self.pkg_text = {d: "\n".join(t) for d, t in self.pkg_text.items()}
        all_text = "\n".join(self.pkg_text.values())
        self.builder_lib = bool(re.search(r"\"github\.com/Masterminds/squirrel\"|\"github\.com/doug-martin/goqu(?:/v\d+)?\"", all_text))
        techs = sorted({t for imp, t in STORE_IMPORTS if ('"' + imp) in all_text and t in ("postgres", "mysql", "sqlite", "mssql")})
        self.sql_tech = techs[0] if len(techs) == 1 else ("sql" if techs else (manifest_engine(idx) or "sql"))
        # functions that take a router: (dir, func) -> (file, param); methods also by receiver type
        self.router_funcs = {}
        self.router_methods = {}
        # functions that build and return a router: (dir, func) -> [(file, receiver type, router local, return line, framework)]
        self.factories = {}
        self.models = {}     # struct name -> (file, line)
        self.router_fid = {}   # (file, router local) -> id of its router fact
        self.unrooted = set()  # (file, router local) mounted somewhere, so not a root
        self.client_cache = {}   # dir -> {receiver name: is an *http.Client}
        for sf in sorted(self.files, key=lambda f: f.path):
            d = os.path.dirname(sf.path)
            for m in _FUNC_HDR.finditer(sf.text):
                for pm in re.finditer(r"(\w+)\s+(\*?[\w.]+)", m.group(4)):
                    if ROUTER_TYPES.fullmatch(pm.group(2)):
                        self.router_funcs[(d, m.group(3))] = (sf.path, pm.group(1))
                        if m.group(2):
                            self.router_methods[(d, m.group(2), m.group(3))] = (sf.path, pm.group(1))
                rt = ROUTER_TYPES.search(m.group(5))
                if rt or re.search(r"\bhttp\.Handler\b", m.group(5)):
                    close = _match_close(sf.text, m.end() - 1)
                    body = sf.text[m.end():close or m.end()]
                    for rm in re.finditer(r"\breturn\s+(\w+)\b", body):
                        cm = re.search(r"\b" + rm.group(1) + r"\s*:=\s*" + CTORS, body)
                        if cm:
                            self.factories.setdefault((d, m.group(3)), []).append(
                                (sf.path, m.group(2), f"{m.group(3)}:{rm.group(1)}", sf.line_of_offset(m.end() + rm.start()), cm.group(1).split(".")[0]))
                            break
            for m in re.finditer(r"^type\s+(\w+)\s+struct\s*\{([^}]*)\}", sf.text, re.M | re.S):
                if "gorm.Model" in m.group(2) or 'gorm:"' in m.group(2) or 'bson:"' in m.group(2) or 'bun:"' in m.group(2) or "bun.BaseModel" in m.group(2) or 'pg:"' in m.group(2):
                    self.models[m.group(1)] = (sf.path, sf.line_of_offset(m.start()), m.group(2), 'bson:"' in m.group(2) and 'gorm:"' not in m.group(2))

    def field_type(self, d, typ, field):
        """(dir, type) of field `field` of struct `typ` declared in package dir d."""
        m = re.search(r"^type\s+" + re.escape(typ) + r"\s+struct\s*\{", self.pkg_text.get(d, ""), re.M)
        if not m:
            return None
        text = self.pkg_text[d]
        close = _match_close(text, m.end() - 1)
        fm = re.search(r"(?:^|[;{\n])\s*" + re.escape(field) + r"\s+\*?(?:(\w+)\.)?(\w+)", text[m.end() - 1:close or len(text)])
        if not fm:
            return None
        return (self.dir_imports.get(d, {}).get(fm.group(1)) if fm.group(1) else d), fm.group(2)

    def var_type(self, sf, var, offset):
        """(dir, type name) of a variable or receiver at `offset` in sf, from its declaration in the enclosing function."""
        d = os.path.dirname(sf.path)
        before = sf.text[:offset]
        fm = None
        for fm in _FUNC_HDR.finditer(before):
            pass
        if fm and fm.group(1) == var:
            return d, fm.group(2)
        seg = before[fm.start():] if fm else before
        am = None
        for am in re.finditer(r"\b" + re.escape(var) + r"\s*(?:,\s*\w+\s*)*:?=\s*&?(?:(\w+)\.)?(\w+)\s*([({])", seg):
            pass
        if not am:
            vms = list(re.finditer(r"\bvar\s+" + re.escape(var) + r"\s+\*?(?:(\w+)\.)?(\w+)", seg))
            vm = (re.search(r"\b" + re.escape(var) + r"\s+\*?(?:(\w+)\.)?(\w+)", fm.group(4)) if fm else None) or (vms[-1] if vms else None)
            if not vm:
                return None
            return (sf.go_imports.get(vm.group(1)) if vm.group(1) else d), vm.group(2)
        tdir = sf.go_imports.get(am.group(1)) if am.group(1) else d
        if tdir is None:
            return None
        if am.group(3) == "{":
            return tdir, am.group(2)
        cm = re.search(r"^func\s+" + re.escape(am.group(2)) + r"\s*\([^)]*\)\s*\(?\s*\*?(?:\w+\.)?(\w+)", self.pkg_text.get(tdir, ""), re.M)
        return (tdir, cm.group(1)) if cm else None

    def chain_type(self, sf, chain, offset):
        """(dir, type) of a selector chain a.b.c (variables and struct fields)."""
        t = self.var_type(sf, chain[0], offset)
        for fld in chain[1:]:
            if not t or t[0] is None:
                return None
            t = self.field_type(t[0], t[1], fld)
        return t if t and t[0] is not None else None

    def resolve_callee(self, sf, expr, offset, table, by_type):
        """Look up the function or method called by `expr` (pkg.F, recv.chain.M or F) in `table` keyed (dir, name),
        using `by_type` keyed (dir, type, name) for methods. -> entry or None."""
        parts = expr.split(".")
        name, d = parts[-1], os.path.dirname(sf.path)
        if not any(k[1] == name for k in table):
            return None
        if len(parts) == 1:
            return _first(table.get((d, name)))
        if len(parts) == 2 and parts[0] in sf.go_imports:
            tdir = sf.go_imports[parts[0]]
            return _first(table.get((tdir, name))) if tdir is not None else None
        t = self.chain_type(sf, parts[:-1], offset)
        if t:
            hit = by_type(t[0], t[1], name)
            if hit:
                return hit
        cands = sorted(k for k in table if k[1] == name)
        if t:
            cands = [k for k in cands if k[0] == t[0]] or cands
        return _first(table[cands[0]]) if len(cands) == 1 else None

    def router_func(self, sf, expr, offset):
        return self.resolve_callee(sf, expr, offset, self.router_funcs, lambda d, t, n: self.router_methods.get((d, t, n)))

    def factory(self, sf, expr, offset):
        def by_type(d, t, n):
            hits = [f for f in self.factories.get((d, n), ()) if f[1] == t]
            return hits[0] if len(hits) == 1 else None
        return self.resolve_callee(sf, expr, offset, {k: v if len(v) == 1 else None for k, v in self.factories.items()}, by_type)

    # ---------------------------------------------------------------- values that reach a call through config and callers
    def type_file(self, d, typ):
        """The file of package dir d that declares type `typ`."""
        for sf in self.files:
            if os.path.dirname(sf.path) == d and re.search(r"^\s*(?:type\s+)?" + re.escape(typ) + r"\s+struct\b", sf.text, re.M):
                return sf.path
        return None

    def env_value(self, name):
        """The one value an env var is given in the repository's committed .env files and compose `environment:`."""
        if self._env_values is None:
            vals = {}
            for rel in getattr(self.idx, "config_files", []):
                fn = os.path.basename(rel)
                compose = fn.startswith(("docker-compose", "compose")) and fn.endswith((".yml", ".yaml"))
                if not (fn.startswith(".env") or compose):
                    continue
                try:
                    with open(os.path.join(self.idx.root, rel), encoding="utf-8", errors="replace") as fh:
                        text = fh.read()
                except OSError:
                    continue
                rx = r"^\s*(?:-\s*)?([A-Z][A-Z0-9_]*)\s*[:=]\s*(.*?)\s*$" if compose else r"^\s*(?:export\s+)?([A-Z][A-Z0-9_]*)\s*=\s*(.*?)\s*$"
                for m in re.finditer(rx, text, re.M):
                    v = m.group(2).split(" #")[0].strip().strip("\"'")
                    if v and "${" not in v and "$" != v[:1]:
                        vals.setdefault(m.group(1), set()).add(v)
            self._env_values = vals
        v = self._env_values.get(name, set())
        return next(iter(v)) if len(v) == 1 else None

    def env_tag(self, chain):
        """cfg.RMQ.ServerExchange -> the env var named by the struct tag of the field (caarlos0/env `env:"X"`,
        envconfig `envconfig:"X"`); several same-named fields are told apart by the field that holds their struct."""
        last = chain[-1]
        cands = []
        for sf in self.files:
            for m in re.finditer(r"^[ \t]*" + re.escape(last) + r"[ \t]+[\w.*\[\]]+[ \t]+`[^`\n]*\b(?:env|envconfig):\"([A-Z0-9_]+)", sf.text, re.M):
                owner = None
                for tm in re.finditer(r"\b(\w+)\s+struct\s*\{", sf.text[:m.start()]):
                    close = _match_close(sf.text, tm.end() - 1)
                    if close is None or close > m.start():
                        owner = tm.group(1)
                cands.append((owner, m.group(1)))
        if not cands or len(chain) < 2:
            return None
        holder = {m.group(1) for sf in self.files for m in re.finditer(r"^[ \t]*" + re.escape(chain[-2]) + r"[ \t]+\*?(?:\w+\.)?(\w+)\b", sf.text, re.M)}
        if holder:
            envs = {e for o, e in cands if o in holder}
        elif re.search(r"(?i)^(c|cfg|conf|config|configuration|env|settings|opts|options)$", chain[-2]):
            envs = {e for _o, e in cands}           # a flat config struct: cfg.Port
        else:
            return None
        return envs.pop() if len(envs) == 1 else None

    def trace_value(self, sf, expr, offset, depth=0, dirs=()):
        """The string a Go expression carries at `offset`: a literal, a constant, os.Getenv, a config struct field with
        an env tag (its value from .env / compose), or a parameter or struct field filled by the callers.
        -> [(value or None, env var or None, (dirs the value passed through, innermost first))]; [] when no
        caller in the analyzed code supplies it (the code is never started)."""
        d = os.path.dirname(sf.path)
        dirs = dirs + (d,) if d not in dirs else dirs
        expr = expr.strip().lstrip("&")
        lit = re.fullmatch(r"\"([^\"]*)\"|`([^`]*)`", expr)
        if lit:
            return [(lit.group(1) if lit.group(1) is not None else lit.group(2), None, dirs)]
        em = re.fullmatch(r"os\.(?:Getenv|LookupEnv)\(\s*\"([A-Z0-9_]+)\"\s*\)", expr)
        if em:
            return [(self.env_value(em.group(1)), em.group(1), dirs)]
        if depth > 6 or not re.fullmatch(r"[A-Za-z_][\w.]*", expr):
            return [(None, None, dirs)]
        parts = expr.split(".")
        fh = None
        for fh in _FUNC_HDR.finditer(sf.text, 0, offset):
            pass
        if len(parts) == 1:
            if fh is not None:
                params = [p.split()[0] for _o, p in _split_top(fh.group(4)) if p.split()]
                if expr in params:
                    return self._through_callers(d, fh.group(2), fh.group(3), params.index(expr), depth, dirs)
                close = _match_close(sf.text, fh.end() - 1)
                body = sf.text[fh.end():close or len(sf.text)]
                am = None
                for am in re.finditer(r"\b" + re.escape(expr) + r"\s*:?=\s*([^\n;]+)", body[:max(0, offset - fh.end())]):
                    pass
                if am and not am.group(1).strip().startswith(("make(", "func")):
                    return self.trace_value(sf, am.group(1).strip(), fh.end() + am.start(1), depth + 1, dirs)
            cm = re.search(r"^\s*(?:const\s+|var\s+)?" + re.escape(expr) + r"\s*(?:\w+\s*)?=\s*(\"[^\"]*\"|`[^`]*`)", self.pkg_text.get(d, ""), re.M)
            return [(cm.group(1)[1:-1], None, dirs)] if cm else [(None, None, dirs)]
        env = self.env_tag(parts)
        if env:
            return [(self.env_value(env), env, dirs)]
        if len(parts) == 2 and parts[0] in sf.go_imports:        # pkg.Const
            tdir = sf.go_imports[parts[0]]
            cm = re.search(r"^\s*(?:const\s+|var\s+)?" + re.escape(parts[1]) + r"\s*(?:\w+\s*)?=\s*\"([^\"]*)\"", self.pkg_text.get(tdir, "") if tdir else "", re.M)
            return [(cm.group(1), None, dirs)] if cm else [(None, None, dirs)]
        # recv.field: the value the package stores in that field (a struct literal key or an assignment)
        out = []
        for psf in self.files:
            if os.path.dirname(psf.path) != d:
                continue
            for m in re.finditer(r"(?:[{,(]|^)\s*" + re.escape(parts[-1]) + r"\s*:\s*([^,\n}]+?)\s*[,\n}]|\.\b" + re.escape(parts[-1]) + r"\s*=\s*([^\n;]+)", psf.text, re.M):
                rhs = (m.group(1) or m.group(2)).strip()
                if rhs == expr:
                    continue
                out += self.trace_value(psf, rhs, m.start(1) if m.group(1) else m.start(2), depth + 1, dirs)
        return out or [(None, None, dirs)]

    def _through_callers(self, d, recv_type, func, pos, depth, dirs):
        out, called = [], False
        for csf in self.files:
            cd = os.path.dirname(csf.path)
            aliases = [a for a, dd in csf.go_imports.items() if dd == d and dd != cd]
            if recv_type:
                pat = r"\.\s*" + re.escape(func) + r"\("       # a method: any receiver of that name in a package that sees the type
                if cd != d and not aliases:
                    continue
            elif cd == d:
                pat = r"(?<![\w.])" + re.escape(func) + r"\("
            elif aliases:
                pat = r"\b(?:" + "|".join(re.escape(a) for a in aliases) + r")\." + re.escape(func) + r"\("
            else:
                continue
            for m in re.finditer(pat, csf.text):
                if re.match(r"\s*func\b", csf.text[csf.text.rfind("\n", 0, m.start()) + 1:m.start()]):
                    continue                          # the declaration itself
                args, _c = _call_args(csf.text, m.end() - 1)
                if args is None or len(args) <= pos:
                    continue
                called = True
                out += self.trace_value(csf, args[pos][1], args[pos][0], depth + 1, dirs)
        return out if called else []

    def lib_aliases(self, d, libs):
        """Identifiers the files of package `d` name the libraries `libs` by (an import path, also matched with a
        trailing /vN). An unaliased import is named by its package clause: nats.go -> nats, goqu/v9 -> goqu."""
        key = (d, libs)
        cache = self.__dict__.setdefault("_lib_alias_cache", {})
        if key in cache:
            return cache[key]
        out = cache[key] = set()
        for sf in self.files:
            if os.path.dirname(sf.path) != d:
                continue
            for a, p in sf.bindings.items():
                if p in libs or re.sub(r"/v\d+$", "", p) in libs:
                    if re.fullmatch(r"v\d+", a):
                        a = p.split("/")[-2]
                    out.add(re.sub(r"^go-|[.-]go$|\.\w+$", "", a))
        out.discard("")
        return out

    def lib_receiver(self, d, recv, libs, ctors, derived, depth=0):
        """True when the receiver expression `recv` in package `d` is a value of the client library `libs`
        (import paths): declared with one of its types (var x *nats.Conn, a field or parameter typed so), assigned
        from one of its constructors (x, err := nats.Connect(..)), from a method in `derived` of such a value
        (ch, err := conn.Channel(); js, _ := nc.JetStream()), or from a local function returning one of its types."""
        if depth > 3:
            return False
        aliases = self.lib_aliases(d, libs)
        if not aliases and not any(self.lib_aliases(od, libs) for od in self.pkg_text):
            return False
        al = "(?:" + "|".join(re.escape(a) for a in aliases) + r")\." if aliases else r"(?!)"
        name = re.escape(recv.split(".")[-1])
        text = self.pkg_text.get(d, "")
        if aliases and re.search(r"\b" + name + r"(?:\s*,\s*\w+)*\s+(?:\*|\[\]|<-chan\s+|chan\s+)?" + al + r"[A-Z]\w*\b", text):
            return True
        if "." in recv:            # r.Builder: a struct field declared in another package (an embedded db wrapper)
            for od in self.pkg_text:
                oa = self.lib_aliases(od, libs) if od != d else None
                if oa and re.search(r"^\s*" + name + r"\s+\*?(?:" + "|".join(re.escape(a) for a in oa) + r")\.[A-Z]\w*\s*(?://.*)?$", self.pkg_text[od], re.M):
                    return True
        for m in re.finditer(r"(?:\b|\.)" + name + r"\s*(?:,\s*[\w.]+\s*)?:?=\s*&?([\w.]+)\(", text):
            fn = re.sub(r"\s+", "", m.group(1))
            parts = fn.split(".")
            if len(parts) >= 2 and parts[0] in aliases and (ctors is None or (len(parts) == 2 and parts[1] in ctors)):
                return True
            if len(parts) >= 2 and (derived is None or parts[-1] in derived) and self.lib_receiver(d, ".".join(parts[:-1]), libs, ctors, derived, depth + 1):
                return True
            if len(parts) == 1 and re.search(r"^func\s+" + re.escape(fn) + r"\([^)]*\)\s*\(?\s*\*?" + al, text, re.M):
                return True
        return False

    def dispatch_table(self, dirs):
        """A message dispatch table along the path a consumer's name came through: a struct field
        map[string]<func type> that its package indexes (s.router[d.Type]), where the func type is a message handler:
        it takes the broker's message (amqp.Delivery, nats.Msg). -> (dir, func type) or None."""
        for d in dirs:
            text = self.pkg_text.get(d, "")
            for m in re.finditer(r"^\s*(\w+)\s+map\[string\]\*?(\w+)\s*$", text, re.M):
                if re.search(r"^type\s+" + re.escape(m.group(2)) + r"\s+func\s*\([^)\n]*\b\w+\.(?:Delivery|Msg)\b", text, re.M) and re.search(r"\.\s*" + re.escape(m.group(1)) + r"\[", text):
                    return d, m.group(2)
        return None

    def dispatch_keys(self, d, typ):
        """[(file, line, key, handler expr)] for the literal keys code puts in a map[string]<pkg>.<typ>:
        routes["v1.task.create"] = r.createTask() and map literals {"k": h}."""
        out = []
        for sf in self.files:
            aliases = [a for a, dd in sf.go_imports.items() if dd == d]
            if not aliases:
                continue
            trx = r"map\[string\]\*?(?:" + "|".join(re.escape(a) for a in aliases) + r")\." + re.escape(typ) + r"\b"
            if not re.search(trx, sf.text):
                continue
            names = set(re.findall(r"\b(\w+)\s+" + trx, sf.text)) | set(re.findall(r"\b(\w+)\s*:?=\s*make\(\s*" + trx, sf.text))
            for n in sorted(names):
                for m in re.finditer(r"\b" + re.escape(n) + r"\[\s*\"([^\"]+)\"\s*\]\s*=\s*([^\n]+)", sf.text):
                    out.append((sf.path, sf.line_of_offset(m.start()), m.group(1), m.group(2).strip()))
            for m in re.finditer(trx + r"\s*\{", sf.text):
                args, _c = _call_args(sf.text, m.end() - 1)
                for off, a in args or []:
                    km = re.match(r"\"([^\"]+)\"\s*:\s*(.+)$", a, re.S)
                    if km:
                        out.append((sf.path, sf.line_of_offset(off), km.group(1), km.group(2).strip()))
        return out


def _first(v):
    return v[0] if isinstance(v, list) else v


def run(idx, facts):
    repo = _Repo(idx)
    for name, (f, line, body, mongo) in sorted(repo.models.items()):
        sf = idx.files[f]
        facts.add("store_access", DET, _ev(sf, line), file=f, technology="mongodb" if mongo else repo.sql_tech, operation="model_definition", logical_name=name)
        fields = [{"name": m.group(1), "type": m.group(2)[:30]} for m in re.finditer(r"^\s*(\w+)\s+([\w.*\[\]]+)", body, re.M) if m.group(1) not in ("gorm",)]
        if fields:
            facts.add("schema", DET, _ev(sf, line, line + body.count("\n") + 1), file=f, name=name, fields=fields, schema_kind="model")
    for sf in repo.files:
        _file(idx, sf, facts, repo)
    _consumers(idx, facts, repo)
    _grpc_interceptors(facts, repo)


def _consumers(idx, facts, repo):
    """One CONSUME entry point per consumed queue, exchange or subject (path '<technology>/<name>'), whose name is
    traced through constructors and config to its value. When the name reached the consumer through a package that
    dispatches each message by a key in a map[string]<handler func> (s.router[d.Type]), every literal key code
    puts in that map is its own entry point ('<technology>/<name> <key>') served by the handler stored under it."""
    done = set()
    for c in repo.consumers:
        sf = c["sf"]
        for value, env, dirs in repo.trace_value(sf, c["expr"], c["offset"]):
            dest = value or "{" + (env or re.sub(r"\s+", "", c["expr"])[:40]) + "}"
            table = repo.dispatch_table(dirs)
            if (c["tech"], dest, sf.path, c["line"], table) in done:
                continue
            done.add((c["tech"], dest, sf.path, c["line"], table))
            facts.add("store_access", DET, _ev(sf, c["line"], c["end"]), file=sf.path, technology=c["tech"], operation="read", logical_name=dest, method="consume")
            keys = repo.dispatch_keys(*table) if table else []
            for kf, kl, key, h in keys:
                ksf = repo.by_path[kf]
                h = h.strip().rstrip(";")
                if h.startswith("func"):
                    off = ksf.text.find("func", ksf.text.find("]", sum(len(x) + 1 for x in ksf.lines[:kl - 1])))
                    bo = ksf.text.find("{", off)
                    bc = _match_close(ksf.text, bo) if bo >= 0 else None
                    attrs = dict(handler_span=(kl, ksf.line_of_offset(bc) if bc is not None else kl))
                else:
                    attrs = dict(handler_ref=h.split("(")[0][:120])
                ctl = []
                chk = _in_handler_authn(repo, ksf, kl, h)
                if chk:
                    ctl.append(facts.add("control", DET, _ev(ksf, kl), file=kf, control_kind="authn", name=chk[:60], scope="route"))
                facts.add("entry_point", DET, _ev(ksf, kl), file=kf, protocol=c["proto"], method="CONSUME", path=f"{c['tech']}/{dest} {key}", router="<consumers>", route_controls=ctl, **attrs)
            if not keys:
                facts.add("entry_point", DET, _ev(sf, c["line"], c["end"]), file=sf.path, protocol=c["proto"], method="CONSUME", path=f"{c['tech']}/{dest}", router="<consumers>", route_controls=[], **c["handler"])


def _grpc_interceptors(facts, repo):
    """grpc.NewServer(grpc.UnaryInterceptor(auth), grpc.ChainUnaryInterceptor(a, b), grpc.StreamInterceptor(..)):
    the interceptors run before every method of every service registered on the server, so with one gRPC server in
    the repository they are controls of its services. An interceptor that lets literal methods through
    (info.FullMethod compared with "/pkg.Service/Method") guards those services only partly: conditional there."""
    eps = [e for e in facts.by_kind("entry_point") if e["detector"] == DET and e["protocol"] == "grpc" and not e.get("infrastructure")]
    if not eps:
        return
    servers, found = 0, []
    for sf in repo.files:
        aliases = [a for a, p in sf.bindings.items() if p == "google.golang.org/grpc"]
        if not aliases:
            continue
        al = "|".join(re.escape(a) for a in aliases)
        servers += len(re.findall(r"\b(?:" + al + r")\.NewServer\(", sf.text))
        for m in re.finditer(r"\b(?:" + al + r")\.(?:Chain)?(?:Unary|Stream)Interceptor\(", sf.text):
            args, _c = _call_args(sf.text, m.end() - 1)
            args = list(args or [])
            while args:
                off, a = args.pop(0)
                nm = re.match(r"[A-Za-z_][\w.]*", a.strip())
                if nm and re.search(r"\bChain(?:Unary|Stream)Server$", nm.group(0)):
                    # go-grpc-middleware v1: grpc.UnaryInterceptor(grpc_middleware.ChainUnaryServer(a, b)) runs a, b in turn
                    inner, _ic = _call_args(sf.text, sf.text.find("(", off))
                    args = list(inner or []) + args
                    continue
                r = _mw_kind(a, set(sf.go_imports))
                if not r and nm and re.search(r"\.(?:Unary|Stream)ServerInterceptor$", nm.group(0)):    # grpc-ecosystem auth.UnaryServerInterceptor(fn)
                    k = classify_control(nm.group(0).split(".")[-2])
                    r = (k, nm.group(0), False) if k else None
                if not r and nm and "." in nm.group(0) and nm.group(0).split(".")[0] not in sf.go_imports and a.strip()[nm.end():].startswith("("):
                    # a method value: ai.Unary() on an interceptor value; its type names what it does (AuthInterceptor)
                    t = repo.chain_type(sf, nm.group(0).split(".")[:-1], off)
                    k = classify_control(t[1]) if t else None
                    if k:
                        mdir = t[0]
                        r = (k, f"{t[1]}.{nm.group(0).split('.')[-1]}", False)
                        found.append((sf, sf.line_of_offset(off), r, mdir))
                        continue
                if r:
                    found.append((sf, sf.line_of_offset(off), r, None))
    if servers != 1:
        return
    for sf, line, (kind, name, cond), mdir in found:
        skipped = set()
        parts = name.split(".")
        d = mdir if mdir else (sf.go_imports.get(parts[0]) if len(parts) > 1 else os.path.dirname(sf.path))
        text = repo.pkg_text.get(d, "") if d is not None else ""
        recv_rx = r"\([^)]*\b" + re.escape(parts[0]) + r"\)\s*" if mdir else r"(?:\([^)]*\)\s*)?"
        fm = re.search(r"^func\s+" + recv_rx + re.escape(parts[-1]) + r"\([^)]*\)[^{\n]*\{", text, re.M)
        bc = _match_close(text, fm.end() - 1) if fm else None
        body = text[fm.end():bc] if fm and bc else ""
        all_cond = False
        if "FullMethod" in body:
            skipped = {s.split(".")[-1] for s in re.findall(r"\"/([\w.]+)/\w+\"", body)}
            # the method is looked up in a table built elsewhere (a constructor argument): which methods it lets
            # through is not known here, so the control is conditional on every service
            all_cond = not skipped and not re.search(r"\binfo\.FullMethod\s*(?:==|!=)", body)
        ids = {}
        for e in eps:
            c = cond or all_cond or e["path"].split(".")[-1] in skipped
            if c not in ids:
                attrs = dict(conditional=True) if c else {}
                ids[c] = facts.add("control", DET, _ev(sf, line), file=sf.path, control_kind=kind, name=name[:60], scope="route", **attrs)
            e.setdefault("route_controls", []).append(ids[c])


def _func_scopes(sf):
    """[(start_line, end_line, func name, {router names}, params text[, opened-from router, prefix, With() args, param])]:
    top-level funcs, and chi closures r.Route("/p", func(r chi.Router) {...}), r.Group(func(..) {...}) and
    r.With(mw).Route/Group(..) that open a sub-router scope. Brace matching skips strings, runes and comments."""
    out = []
    for m in re.finditer(r"^func\s+(?:\(([^)]*)\)\s*)?(\w+)\(([^)]*)\)[^{]*\{", sf.text, re.M):
        close = _match_close(sf.text, m.end() - 1)
        params = {pm.group(1) for pm in re.finditer(r"(\w+)\s+(\*?[\w.]+)", m.group(3)) if ROUTER_TYPES.fullmatch(pm.group(2))}
        out.append((sf.line_of_offset(m.start()), sf.line_of_offset(close if close is not None else len(sf.text)), m.group(2), params, m.group(3)))
    seen = set()
    for m in re.finditer(r"\b(\w+)(?:\.With\(((?:[^()]|\([^()]*\))*)\))?\.(Route|Group)\(\s*(?:\"([^\"]*)\"\s*,\s*)?func\(\s*(\w+)\s+chi\.Router\s*\)\s*\{", sf.text):
        start = sf.line_of_offset(m.start())
        close = _match_close(sf.text, m.end() - 1)
        name = f"chi{start}" if start not in seen else f"chi{start}.{m.start()}"
        seen.add(start)
        out.append((start, sf.line_of_offset(close if close is not None else len(sf.text)), name, {m.group(5)}, "", m.group(1), m.group(4) or "", m.group(2) or "", m.group(5)))
    return out


def _http_client(pkg_text, recv, cache):
    """True when `recv` (http, http.DefaultClient, a var or field typed *http.Client) is an HTTP client."""
    if recv in ("http", "http.DefaultClient"):
        return True
    base = re.escape(recv.split(".")[-1])
    if base not in cache:
        cache[base] = _http_client_uncached(pkg_text, base)
    return cache[base]


def _http_client_uncached(pkg_text, base):
    return bool(re.search(r"\b" + base + r"\s*(?::=|=|:)\s*&?http\.Client\s*\{|\b" + base + r"\s+\*?http\.Client\b", pkg_text))


def _outbound_http(sf, facts, i, l, lo, pkg_text, client_cache):
    """http.Get/Post/Head/PostForm, client.Get(..) on an *http.Client, http.NewRequest(WithContext)(..): the URL
    argument resolves to a literal host, an env var (os.Getenv, a variable or struct field set from one) or variable:<expr>."""
    m = re.search(r"\"(https?)://%s[^\"]*\"\s*,\s*([\w.]+)\b", l) or re.search(r"\"(https?)://\"\s*\+\s*([\w.]+)\b", l)
    if m:
        env = _env_for(pkg_text, m.group(2))
        facts.add("outbound_call", DET, _ev(sf, i), file=sf.path, protocol=m.group(1), operation="http", sdk_service=None, host=("env:" + env) if env else "variable:" + m.group(2)[:30], entity_kind="system", package="net/http")
        return
    urls = []
    for m in re.finditer(r"\b((?:\w+\.)*\w+)\.(Get|Post|Head|PostForm)\(", l):
        if _http_client(pkg_text, m.group(1), client_cache):
            args, _ = _call_args(sf.text, lo + m.end() - 1)
            if args:
                urls.append(args[0][1])
    for m in re.finditer(r"\bhttp\.NewRequest(WithContext)?\(", l):
        args, _ = _call_args(sf.text, lo + m.end() - 1)
        args = (args or [])[1 if m.group(1) else 0:]
        if len(args) >= 2:
            urls.append(args[1][1])
    for url in urls:
        tgt = _url_target(url, sf.text[:lo], pkg_text)
        if tgt == "local":
            continue
        host, scheme, literal = tgt or ("variable:" + re.sub(r"\s+", "", url)[:30], "unknown", False)
        facts.add("outbound_call", DET, _ev(sf, i), file=sf.path, protocol=scheme, operation="http", sdk_service=None, host=host, entity_kind="system", package="net/http")
        if literal and scheme == "http":
            facts.add("weakness", DET, _ev(sf, i), file=sf.path, weakness_kind="unencrypted_transport", name=f"plain http:// to {host}")


def _url_target(expr, before, pkg_text, depth=0):
    """(host, scheme, from a literal) for a URL expression, "local" for a local or relative target, None if unknown.
    Follows `u := <expr>` assignments earlier in the file, os.Getenv and variables or fields set from env vars."""
    expr = expr.strip()
    lit = re.match(r"\"(https?)://([^\"]*)\"", expr)
    if lit and lit.group(2) and not lit.group(2).startswith("%"):
        host, scheme = host_of_url(lit.group(1) + "://" + lit.group(2))
        return "local" if not host or is_local(host) else (host, scheme, True)
    scheme = lit.group(1) if lit else "unknown"
    if expr.startswith(("\"", "`")) and not lit:
        return "local"                            # a relative or non-http literal
    em = re.search(r"os\.Getenv\(\s*\"([A-Z0-9_]+)\"", expr)
    if em:
        return "env:" + em.group(1), scheme, False
    rest = re.sub(r"^\"[^\"]*\"\s*\+\s*", "", expr) if lit else expr
    rest = re.sub(r"^fmt\.Sprintf\(\s*\"[^\"]*\"\s*,\s*", "", rest)
    lead = re.match(r"[A-Za-z_][\w.]*", rest)
    if not lead:
        return None
    env = _env_for(pkg_text, lead.group(0))
    if env:
        return "env:" + env, scheme, False
    if depth < 3 and re.fullmatch(r"\w+", lead.group(0)):
        am = None
        for am in re.finditer(r"\b" + re.escape(lead.group(0)) + r"\s*:?=\s*([^\n]+)", before):
            pass
        if am:
            t = _url_target(am.group(1), before[:am.start()], pkg_text, depth + 1)
            if t and t != "local" and scheme != "unknown" and t[1] == "unknown":
                t = (t[0], scheme, t[2])
            return t
    return None


def _amqp_source(sf, sc, qarg, starts):
    """(expr, offset) naming what a Channel.Consume reads: its queue when the queue is named, else the exchange the
    server-named queue (QueueDeclare("", ..)) is bound to with QueueBind(q.Name, key, exchange)."""
    off, q = qarg
    lo = starts[sc[0] - 1] if sc else 0
    hi = starts[sc[1]] if sc and sc[1] < len(starts) else len(sf.text)
    body = sf.text[lo:hi]
    qm = re.fullmatch(r"(\w+)\.Name", q.strip())
    if qm:
        dm = re.search(r"\b" + re.escape(qm.group(1)) + r"\s*,\s*\w+\s*:?=\s*[\w.]+\.QueueDeclare\(", body)
        args = _call_args(sf.text, lo + dm.end() - 1)[0] if dm else None
        if args:
            off, q = args[0]
    if re.fullmatch(r"\"\"|``|\w+\.Name", q.strip()):
        bm = re.search(r"\.QueueBind\(", body)
        args = _call_args(sf.text, lo + bm.end() - 1)[0] if bm else None
        if args and len(args) > 2:
            return args[2][1], args[2][0]
    return q, off


def _import_of(sf, ident):
    """Import path a package identifier refers to; a path ending in a major version (/v2) is named by the segment before it."""
    if ident in sf.bindings and not re.fullmatch(r"v\d+", ident):
        return sf.bindings[ident]
    for p in [x[0] for x in sf.imports] or sf.bindings.values():
        segs = p.split("/")
        if len(segs) > 1 and re.fullmatch(r"v\d+", segs[-1]) and segs[-2] == ident:
            return p
    return None


def _prom_pkg(sf, ident):
    """The import path when `ident` is a Prometheus middleware package for fiber or gin (it serves the metrics route itself)."""
    p = _import_of(sf, ident) or ""
    return p if re.search(r"(?:^|/)(?:fiberprometheus|ginprom)(?:/v\d+)?$|gofiber/contrib(?:/v\d+)?/(?:fiber)?prometheus(?:/v\d+)?$", p) else None


def _metrics_middleware_path(sf, arg):
    """app.Use(fiberprometheus.New(fiberprometheus.Config{MetricsPath: "/metrics"})) (gofiber/contrib): the route the
    middleware answers itself, "/metrics" by default. The older New(serviceName) form registers through RegisterAt."""
    m = re.match(r"\s*(\w+)\.New\(", arg)
    p = _prom_pkg(sf, m.group(1)) if m else None
    if not p or not re.search(r"gofiber/contrib/v\d+/prometheus", p):
        return None
    pm = re.search(r"\bMetricsPath\s*:\s*\"([^\"]+)\"", arg)
    return pm.group(1) if pm else "/metrics"


_TOKEN_CHECK_RX =re.compile(r"\b(?:jwt\.Parse(?:WithClaims)?|\w*\.?Parse(?:Token|JWT|AccessToken)|Verify(?:Token|JWT|IDToken|AccessToken)|ValidateToken)\(")


def _in_handler_authn(repo, sf, line, expr):
    """A message handler that verifies a token from the message and returns on failure (extractUserID(d, ..) that
    calls jwt ParseToken, then `if err != nil { return }`): the name of that check, or None."""
    d = os.path.dirname(sf.path)
    pkg = repo.pkg_text.get(d, "")
    body = ""
    hm = re.match(r"(?:\w+\.)?(\w+)\(\s*\)$", expr.strip())
    if expr.strip().startswith("func"):
        off = sf.text.find(expr.strip()[:40], sum(len(x) + 1 for x in sf.lines[:line - 1]))
        bo = sf.text.find("{", off) if off >= 0 else -1
        bc = _match_close(sf.text, bo) if bo >= 0 else None
        body = sf.text[bo:bc or bo]
    elif hm or re.fullmatch(r"(?:\w+\.)?\w+", expr.strip()):
        name = hm.group(1) if hm else expr.strip().split(".")[-1]
        fm = re.search(r"^func\s+(?:\([^)]*\)\s*)?" + re.escape(name) + r"\([^)]*\)[^{\n]*\{", pkg, re.M)
        bc = _match_close(pkg, fm.end() - 1) if fm else None
        body = pkg[fm.end():bc] if fm and bc else ""
    if not body:
        return None

    def returns_on_error(after):
        return re.match(r"[^\n]*\n\s*if\s+err\s*!=\s*nil\s*\{\s*(?:[^{}]*\n\s*)?return\b", after)

    for cm in re.finditer(r"\berr\s*:?=\s*(?:[\w.]+\.)?(\w+)\(|,\s*err\s*:?=\s*(?:[\w.]+\.)?(\w+)\(", body):
        callee = cm.group(1) or cm.group(2)
        if not returns_on_error(body[cm.end():]):
            continue
        if _TOKEN_CHECK_RX.search(body[cm.start():cm.end()]):
            return callee
        fm = re.search(r"^func\s+(?:\([^)]*\)\s*)?" + re.escape(callee) + r"\([^)]*\)[^{\n]*\{", pkg, re.M)
        bc = _match_close(pkg, fm.end() - 1) if fm else None
        cbody = pkg[fm.end():bc] if fm and bc else ""
        tm = _TOKEN_CHECK_RX.search(cbody)
        if tm and returns_on_error(cbody[tm.start():]):
            return callee
    return None


def _file(idx, sf, facts, repo):
    text, lines = sf.text, sf.lines
    amqp_lib = any(v in AMQP_LIBS for v in sf.bindings.values())
    nats_lib = any(v in NATS_LIBS for v in sf.bindings.values())
    starts = [0] + [m.end() for m in re.finditer(r"\n", text)]
    d = os.path.dirname(sf.path)
    pkg_text = repo.pkg_text.get(d, text)
    scopes = _func_scopes(sf)
    is_web = bool(WEB_IMPORTS.search(text))
    uses_gorm = "gorm" in pkg_text
    imports = set(sf.go_imports)
    routers = set()
    fw = {}                                    # router local -> framework (decides echo's handler-first argument order)
    fac_alias = {}                             # x := F(): router local -> (file, local) of the router factory F returns
    file_fw = "echo" if re.search(r"\"github\.com/labstack/echo(?:/v\d+)?\"", text) and not re.search(r"\"github\.com/(gin-gonic/gin|gofiber/fiber|go-chi/chi|gorilla/mux)", text) else None

    scope_cache = {}

    def inner_scopes(line, exclude_start=False):
        key = (line, exclude_start)
        if key not in scope_cache:
            inner = [s for s in scopes if s[0] <= line <= s[1] and not (exclude_start and s[0] == line and len(s) > 5)]
            scope_cache[key] = sorted(inner, key=lambda s: (s[1] - s[0], -s[0]))
        return scope_cache[key]

    def scope_of(line, exclude_start=False):
        inner = inner_scopes(line, exclude_start)
        return inner[0] if inner else None

    def local(name, line, exclude_start=False):
        """Router key of a variable: scoped to the innermost enclosing function or chi closure that declares it."""
        for s in inner_scopes(line, exclude_start):
            if name in s[3]:
                return f"{s[2]}:{name}"
        return name

    def declare(name, line, col):
        """A `name :=` router declared inside a function body is local to it."""
        s = scope_of(line)
        decl = re.match(r"\s*(?:,\s*\w+\s*)*:=", lines[line - 1][col:])
        if s and decl:
            s[3].add(name)
        return local(name, line)

    def add_router(loc, line, root, framework=None):
        routers.add(loc)
        if framework:
            fw.setdefault(loc, framework)
        key = (sf.path, loc)
        if key not in repo.router_fid:
            repo.router_fid[key] = facts.add("router", DET, _ev(sf, line), file=sf.path, local=loc, own_prefix="", root=root and key not in repo.unrooted)

    def unroot(file, loc):
        repo.unrooted.add((file, loc))
        fid = repo.router_fid.get((file, loc))
        if fid:
            facts.get(fid)["root"] = False

    def mount(line, parent, prefix, child_file, child_local, end=None):
        facts.add("router_mount", DET, _ev(sf, line, end), file=sf.path, parent=parent, prefix=prefix, child_file=child_file, child_local=child_local)

    def mw_controls(args, line, end, router=None, ordered=True, path_prefix=None, router_file=None):
        out = []
        for _, a in args:
            r = _mw_kind(a, imports)
            if not r and re.match(r"^[\w.]+$", a.strip()) and not a.strip().startswith(("middleware.", "http.")):
                # r.Use(rs.accountCtx): not a control, but its code runs for the routes registered in the same block
                depth, lo = 0, line
                while lo > 1:
                    lo -= 1
                    depth += lines[lo - 1].count("}") - lines[lo - 1].count("{")
                    if depth < 0:
                        break
                depth, hi = 0, line
                while hi < len(lines):
                    depth += lines[hi].count("{") - lines[hi].count("}")
                    hi += 1
                    if depth < 0:
                        break
                facts.add("route_hook", DET, _ev(sf, line), file=sf.path, ref=a.strip()[:80], scope="block", span=(lo, hi))
            if r:
                attrs = dict(scope="router", router=router, ordered=ordered) if router else dict(scope="route")
                if router_file and router_file != sf.path:
                    attrs["router_file"] = router_file
                if path_prefix:
                    attrs["path_prefix"] = path_prefix
                if r[2]:
                    attrs["conditional"] = True
                    # a Skipper that only lets some HTTP methods through leaves the other methods guarded
                    sk = re.search(r"\bSkipper\s*:\s*func[^{]*\{(.*)", a, re.S)
                    skm = sorted(set(re.findall(r"Method\s*==\s*(?:\"(\w+)\"|http\.Method(\w+))", sk.group(1)))) if sk else []
                    skm = [(x or y).upper() for x, y in skm]
                    if skm and not re.search(r"Method\s*!=", sk.group(1)):
                        attrs["skip_methods"] = skm
                        # `Method == "GET" && Path() != "/feed"`: the named paths are not skipped even for that method
                        # Each exception belongs to the method tested in the same && clause.
                        exc = []
                        for clause in re.split(r"\|\|", sk.group(1)):
                            cm_ = re.search(r"Method\s*==\s*(?:\"(\w+)\"|http\.Method(\w+))", clause)
                            for pth in re.findall(r"\w+\.Path\(\)\s*!=\s*\"([^\"]+)\"", clause):
                                if cm_:
                                    exc.append((cm_.group(1) or cm_.group(2)).upper() + " " + pth)
                        if exc:
                            attrs["skip_except_paths"] = sorted(set(exc))
                out.append(facts.add("control", DET, _ev(sf, line, end), file=sf.path, control_kind=r[0], name=r[1][:60], **attrs))
        return out

    def end_line(off):
        return sf.line_of_offset(off) if off is not None else None

    def literal(expr):
        """Value of a string literal, or of an identifier bound to one in this package (const adminPrefix = "/admin")."""
        m = re.fullmatch(r"\"([^\"]*)\"|`([^`]*)`", expr.strip())
        if m:
            return m.group(1) if m.group(1) is not None else m.group(2)
        if re.fullmatch(r"[A-Za-z_]\w*", expr.strip()):
            cm = re.search(r"\b" + re.escape(expr.strip()) + r"\s*(?:\w+\s*)?:?=\s*\"([^\"]*)\"", pkg_text)
            return cm.group(1) if cm else None
        return None

    def unwrap(handler, mw):
        """requireAuth(http.HandlerFunc(h)), http.StripPrefix("/api", api): peel wrappers off a handler.
        -> (handler, StripPrefix prefix or None); classified wrappers are appended to mw."""
        strip = None
        for _ in range(8):
            wm = re.match(r"^([\w.]+)\((.*)\)$", handler.strip(), re.S)
            if not wm or not wm.group(2).strip() or wm.group(2).lstrip().startswith("func"):
                break
            outer, inner = wm.group(1), _split_top(wm.group(2))
            if not inner:
                break
            if outer == "http.StripPrefix" and len(inner) > 1:
                strip = literal(inner[0][1]) or ""
                handler = inner[1][1]
            elif outer in ("http.HandlerFunc", "http.Handler", "http.TimeoutHandler", "http.MaxBytesHandler"):
                handler = inner[0][1]
            elif _mw_kind(outer, imports):
                mw.append((0, outer))
                handler = inner[0][1]
            else:
                break
        return handler.strip(), strip

    def handler_mount(i, parent, handler_args, line_end):
        """mux.Handle("/api/", http.StripPrefix("/api", requireAuth(api))), r.PathPrefix("/v2").Handler(v2): a router
        passed as a handler is a mount. -> True when it was one."""
        if not handler_args:
            return False
        mw = []
        h, strip = unwrap(handler_args[-1][1], mw)
        child = fac_alias.get(local(h, i), (sf.path, local(h, i)))
        if child[1] not in routers and child[0] == sf.path:
            fm = re.fullmatch(r"((?:\w+\.)*\w+)\(\s*\)", h)      # http.StripPrefix("/api", apiRouter())
            fac = repo.factory(sf, fm.group(1), starts[i - 1]) if fm else None
            child = (fac[0], fac[2]) if fac else None
        if not child or child == (sf.path, parent):
            return False
        mount(i, parent, strip or "", child[0], child[1], line_end)
        mw_controls(mw, i, line_end, router=child[1], ordered=False, router_file=child[0])
        unroot(*child)
        return True

    for s in scopes:
        for p in sorted(s[3]):
            fwm = re.search(r"\b" + re.escape(p) + r"\s+\*?(\w+)\.", s[4])
            add_router(f"{s[2]}:{p}", s[0], False, fwm.group(1) if fwm else ("chi" if len(s) > 5 else None))
    closures = {}
    for s in scopes:
        if len(s) > 5:
            closures.setdefault(s[0], []).append(s)
    # join method-chain continuation lines into statements: (first line, text)
    stmts = []
    i = 0
    while i < len(lines):
        t = lines[i]; start = i + 1
        while i + 1 < len(lines) and (lines[i + 1].lstrip().startswith(".") or t.rstrip().endswith((".", ",", "("))) and len(t) < 2000:
            i += 1; t = (t.rstrip() if t.rstrip().endswith(".") else t + " ") + lines[i].strip()
        stmts.append((start, t)); i += 1

    for i, l in enumerate(lines, 1):
        s = l.strip()
        if s.startswith("//"):
            continue
        lo = starts[i - 1]
        for c in closures.get(i, ()):       # chi closure: mount it on the router it was opened from
            child = f"{c[2]}:{c[8]}"
            mount(i, local(c[5], i, exclude_start=True), c[6], sf.path, child)
            if c[7]:                        # r.With(mw...).Route(..) / .Group(..): the With middleware guards the closure
                mw_controls(_split_top(c[7]), i, None, router=child, ordered=False)
        for imp, tech in STORE_IMPORTS:
            if s.endswith('"' + imp + '"') or ('"' + imp + "/") in s or s.endswith('"' + imp + '"'):
                if tech != "sql":
                    facts.add("store_access", DET, _ev(sf, i), file=sf.path, technology=tech, operation="client_init", package=imp)
        for imp, (name, host, kind) in SDK_IMPORTS:
            if ('"' + imp) in s:
                facts.add("outbound_call", DET, _ev(sf, i), file=sf.path, protocol="https", operation="sdk_import", sdk_service=name, host=host, entity_kind=kind, package=imp)
        # mail sent over SMTP: net/smtp, go-mail, gomail
        if re.search(r"\bsmtp\.SendMail\(|\.DialAndSend(?:WithContext)?\(", l) and re.search(r'"net/smtp"|go-mail"|gomail|go-simple-mail', sf.text):
            facts.add("outbound_call", DET, _ev(sf, i), file=sf.path, protocol="smtp", operation="send", sdk_service="SMTP mail relay", host=None, entity_kind="system", package="smtp")
        for m in re.finditer(r"os\.Getenv\(\s*\"([A-Z0-9_]+)\"", l):
            if is_secret_name(m.group(1)):
                facts.add("config_value", DET, _ev(sf, i), file=sf.path, name=m.group(1), data_class="secret")
        if re.search(r"InsecureSkipVerify:\s*true", l):
            facts.add("weakness", DET, _ev(sf, i), file=sf.path, weakness_kind="tls_verification_disabled", name="InsecureSkipVerify: true")
        m = re.search(r"\b(?:http\.ListenAndServe(TLS)?|\w+\.Run(TLS)?|\w+\.Start(TLS)?|\w+\.Listen)\(\s*([^,)]*)", l)
        if m and is_web and re.search(r"(ListenAndServe|\.Run(TLS)?\(|\.Start|\.Listen\()", l) and not re.search(r"\b(cmd|exec|wg|t|group)\.", l):
            facts.add("listener", DET, _ev(sf, i), file=sf.path, port=m.group(4).strip()[:40] or "?", tls=bool(m.group(1) or m.group(2) or m.group(3)))
        m = re.search(r"net\.Listen\(\"tcp\",\s*([^)]+)\)", l)
        if m:
            facts.add("listener", DET, _ev(sf, i), file=sf.path, port=m.group(1).strip()[:40], tls=False)
        # ---- gRPC
        m = re.search(r"\b\w+\.Register(\w+)Server\(", l)
        if m:
            # protoc-gen-go-grpc names the function Register<proto service name>Server: the name is used as is
            attrs = {}
            args, _c = _call_args(text, lo + m.end() - 1)
            if args and len(args) > 1:            # the implementation: its type's methods serve the service
                impl = args[1][1].strip().lstrip("&")
                tm = re.match(r"(?:(\w+)\.)?([A-Z_a-z]\w*)\s*\{", impl)
                t = ((sf.go_imports.get(tm.group(1)) if tm.group(1) else d), tm.group(2)) if tm else \
                    (repo.chain_type(sf, impl.split("."), lo + m.start()) if re.fullmatch(r"[A-Za-z_][\w.]*", impl) else None)
                cm = re.match(r"(?:(\w+)\.)?(\w+)\(", impl) if not tm and not t else None
                if cm:                            # pb.RegisterXServer(s, svc.NewXServer(db)): the constructor's result type
                    cdir = sf.go_imports.get(cm.group(1)) if cm.group(1) else d
                    rm = re.search(r"^func\s+" + re.escape(cm.group(2)) + r"\s*\([^)]*\)\s*\(?\s*\*?(\w+)", repo.pkg_text.get(cdir, ""), re.M) if cdir is not None else None
                    t = (cdir, rm.group(1)) if rm else None
                tf = repo.type_file(t[0], t[1]) if t and t[0] is not None else None
                if tf:
                    attrs = dict(handler_file=tf, handler_class=t[1])
            facts.add("entry_point", DET, _ev(sf, i), file=sf.path, protocol="grpc", method="grpc", path=m.group(1), router="<grpc>", handler_scope="package", **attrs)
        m = re.search(r"\b(\w+)\.Register\(\s*\w", l)
        if m and sf.bindings.get(m.group(1)) == "google.golang.org/grpc/reflection":
            # the server reflection service the grpc library registers itself
            facts.add("entry_point", DET, _ev(sf, i), file=sf.path, protocol="grpc", method="grpc", path="ServerReflection", router="<grpc>", infrastructure=True, provided_by="grpc reflection")
        # ---- message consumers: RabbitMQ Channel.Consume(queue, ..), NATS Conn.Subscribe(subject, handler)
        if amqp_lib:
            for m in re.finditer(r"\b([\w.]+)\.Consume\(", l):
                args, close = _call_args(text, lo + m.end() - 1)
                if args and repo.lib_receiver(d, m.group(1), AMQP_LIBS, ("Dial", "DialConfig", "DialTLS", "DialTLS_ExternalAuth"), ("Channel",)):
                    expr, off = _amqp_source(sf, scope_of(i), args[0], starts)
                    sc = scope_of(i)
                    hattrs = dict(handler_span=(sc[0], sc[1])) if sc else {}
                    vm = re.search(r"\b(\w+)\s*(?:,\s*\w+\s*)?:?=\s*$", l[:m.start()])
                    if vm and sc:                 # msgs, err := ch.Consume(..); for d := range msgs { .. }: the loop handles each delivery
                        rm = re.compile(r"\bfor\s+\w+\s*:?=\s*range\s+" + re.escape(vm.group(1)) + r"\s*\{").search(text, lo, starts[sc[1]] if sc[1] < len(starts) else len(text))
                        rc = _match_close(text, rm.end() - 1) if rm else None
                        if rc is not None:
                            hattrs = dict(handler_span=(sf.line_of_offset(rm.start()), sf.line_of_offset(rc)))
                    repo.consumers.append(dict(sf=sf, line=i, end=end_line(close), tech="rabbitmq", proto="amqp", expr=expr, offset=off, handler=hattrs))
        if nats_lib:
            for m in re.finditer(r"\b([\w.]+)\.(Subscribe|QueueSubscribe|ChanSubscribe|ChanQueueSubscribe|SubscribeSync|QueueSubscribeSync)\(", l):
                args, close = _call_args(text, lo + m.end() - 1)
                if not args or not repo.lib_receiver(d, m.group(1), NATS_LIBS, ("Connect", "NewEncodedConn", "New"), ("JetStream", "Conn")):
                    continue
                h = args[-1][1] if m.group(2) in ("Subscribe", "QueueSubscribe") and len(args) > 1 else ""
                if h.startswith("func"):
                    bo = text.find("{", args[-1][0])
                    bc = _match_close(text, bo) if bo >= 0 else None
                    hattrs = dict(handler_span=(sf.line_of_offset(args[-1][0]), sf.line_of_offset(bc) if bc is not None else i))
                elif re.fullmatch(r"[A-Za-z_][\w.]*", h):
                    hattrs = dict(handler_ref=h)
                else:
                    # ChanSubscribe(subj, ch) / SubscribeSync(subj): no callback; the loop that receives from the
                    # channel (range ch, <-ch) or the subscription (sub.NextMsg) handles each message. None found: no handler.
                    sc = scope_of(i)
                    hattrs = {}
                    if m.group(2).startswith("Chan") and len(args) > 1:
                        recv_rx = r"(?:\brange\s+" + re.escape(args[-1][1].strip()) + r"\b|<-\s*" + re.escape(args[-1][1].strip()) + r"\b)"
                    else:
                        vm = re.search(r"\b(\w+)\s*(?:,\s*\w+\s*)?:?=\s*$", l[:m.start()])
                        recv_rx = r"\b" + re.escape(vm.group(1)) + r"\.NextMsg(?:WithContext)?\(" if vm else None
                    if sc and recv_rx:
                        hi = starts[sc[1]] if sc[1] < len(starts) else len(text)
                        for fm in re.finditer(r"\bfor\b[^{\n]*\{", text[lo:hi]):
                            fo = lo + fm.end() - 1
                            fc = _match_close(text, fo)
                            if fc is not None and re.search(recv_rx, text[lo + fm.start():fc]):
                                hattrs = dict(handler_span=(sf.line_of_offset(lo + fm.start()), sf.line_of_offset(fc)))
                                break
                repo.consumers.append(dict(sf=sf, line=i, end=end_line(close), tech="nats", proto="pubsub", expr=args[0][1], offset=args[0][0], handler=hattrs))
        m = re.search(r"\b\w+\.New(\w+)Client\(\s*([\w.]+)", l)
        if m and ("grpc" in pkg_text) and m.group(1) not in ("HTTP", "Redis", "Mongo"):
            env = _env_for(pkg_text, m.group(2))
            facts.add("outbound_call", DET, _ev(sf, i), file=sf.path, protocol="grpc", operation=f"grpc {m.group(1)}", sdk_service=None, host=("env:" + env) if env else f"svc:{m.group(1)}", entity_kind="system", package="grpc",
                      insecure="insecure.NewCredentials" in pkg_text or "WithInsecure" in pkg_text, service_hint=m.group(1))
        m = re.search(r"\bgrpc\.(?:Dial|DialContext|NewClient)\(\s*(?:ctx,\s*)?([^,)]+)", l)
        if m and not re.search(r"\bpb\.New\w+Client\(", pkg_text):
            arg = m.group(1).strip()
            host = arg.strip('"').split(":")[0] if arg.startswith('"') else None
            sdk = None
            if host is None:
                fh = None
                for fh in _FUNC_HDR.finditer(sf.text, 0, lo):
                    pass
                env = _dial_env(sf.text, pkg_text, arg, fh)
                host = ("env:" + env) if env else "variable:" + arg[:30]
                if env and re.search(r"COLLECTOR|OTEL|OTLP", env) and "go.opentelemetry.io/otel/exporters/otlp" in pkg_text:
                    sdk, host = "OTLP collector", None        # the connection handed to the OTLP exporter
            if sdk or not is_local(host):
                facts.add("outbound_call", DET, _ev(sf, i), file=sf.path, protocol="grpc", operation="grpc dial", sdk_service=sdk, host=host, entity_kind="system", package="grpc", insecure="insecure" in pkg_text)
        if "insecure.NewCredentials()" in l or "grpc.WithInsecure()" in l:
            facts.add("weakness", DET, _ev(sf, i), file=sf.path, weakness_kind="unencrypted_transport", name="gRPC client with insecure credentials")
        # ---- outbound HTTP
        _outbound_http(sf, facts, i, l, lo, pkg_text, repo.client_cache.setdefault(d, {}))
        # ---- routers, groups, mounts
        m = APP_CTOR.search(l)
        if m:
            loc = declare(m.group(1), i, m.end(1))
            add_router(loc, i, True, m.group(2).split(".")[0])
            facts.add("app", DET, _ev(sf, i), file=sf.path, framework=m.group(2).split(".")[0])
        else:
            m = re.search(r"\b(\w+)\s*(?:,\s*\w+\s*)?:?=\s*((?:\w+\.)?\w+)\(", l)
            fac = repo.factory(sf, m.group(2), lo + m.start(2)) if m and m.group(2).split(".")[0] not in ("http", "gin", "echo", "chi", "fiber", "mux") else None
            if fac:                                  # r := router.New(): the router a project factory builds and returns
                loc = declare(m.group(1), i, m.end(1))
                fac_alias[loc] = (fac[0], fac[2])
                add_router(loc, i, False, fac[4])
                facts.add("app", DET, _ev(sf, i), file=sf.path, framework=fac[4])
                fsf = repo.by_path[fac[0]]
                facts.add("router_mount", DET, _ev(fsf, fac[3]), file=fac[0], parent=fac[2], prefix="", child_file=sf.path, child_local=loc)
                is_web = True
        m = GROUP_RX.search(l)
        if m and m.group(3) is None and m.group(4) is None and m.group(5) is None and fw.get(local(m.group(2), i)) == "chi":
            m = None                             # chi r.Group(fn) takes a function, not a prefix
        if m and (local(m.group(2), i) in routers or m.group(2) in routers) and is_web:
            parent = local(m.group(2), i)
            child = declare(m.group(1), i, m.end(1))
            add_router(child, i, False, fw.get(parent))
            prefix = m.group(4) or m.group(5) or ""
            close = None
            gp = l.find(".Group(", m.start(2))
            if gp >= 0 and m.group(4) is None and m.group(5) is None:
                args, close = _call_args(text, lo + gp + 6)
                prefix = (m.group(3) if m.group(3) is not None else (literal(args[0][1]) if args else None))
                if prefix is None:
                    prefix = "{" + (args[0][1] if args else "?")[:40] + "}"
                mw_controls((args or [])[1:], i, end_line(close), router=child)
            mount(i, parent, prefix, sf.path, child, end_line(close))
        # register(r.Group("/p", mw...)), h.Register(v1), pkg.Register(e.Group("/api")): a router passed to a function
        for m in re.finditer(r"(?:\b((?:\w+\.)*\w+)\.)?\b(\w+)\(\s*(\w+)(?=\s*(?:[,)]|\.Group\())", l):
            chain, fn, arg = m.groups()
            argl = local(arg, i)
            if argl not in routers or fn in ("Group", "Use", "With", "Route", "Mount", "Handle", "HandleFunc"):
                continue
            hit = repo.router_func(sf, (chain + "." if chain else "") + fn, lo + m.start())
            if not hit:
                continue
            child_local = f"{fn}:{hit[1]}"
            rest = l[m.end():]
            gm = re.match(r"\s*\.Group\(", rest)
            if not gm:
                mount(i, argl, "", hit[0], child_local)
                continue
            args, close = _call_args(text, lo + m.end() + gm.end() - 1)
            if not args or not re.match(r"\s*[,)]", text[close + 1:]):
                continue
            prefix = literal(args[0][1])
            prefix = prefix if prefix is not None else "{" + args[0][1][:40] + "}"
            mws = [(o, a) for o, a in args[1:] if _mw_kind(a, imports)]
            if not mws:
                mount(i, argl, prefix, hit[0], child_local)
                continue
            anon = f"group@{i}:{m.end()}"          # an anonymous group carries the middleware, off the parent's other routes
            add_router(anon, i, False, fw.get(argl))
            mount(i, argl, prefix, sf.path, anon, end_line(close))
            mw_controls(mws, i, end_line(close), router=anon)
            mount(i, anon, "", hit[0], child_local)
        # chi r.Route("/p", adminRoutes) / r.Group(adminRoutes): a named function opens the sub-router
        for m in re.finditer(r"\b(\w+)\.(?:Route\(\s*\"([^\"]*)\"\s*,\s*|Group\(\s*)((?:\w+\.)?\w+)\s*\)", l):
            if local(m.group(1), i) in routers:
                hit = repo.router_func(sf, m.group(3), lo + m.start())
                if hit:
                    mount(i, local(m.group(1), i), m.group(2) or "", hit[0], f"{m.group(3).split('.')[-1]}:{hit[1]}")
        # chi r.Mount("/p", sub) / r.Mount("/p", res.Router()): the sub-router serves under the prefix
        for m in re.finditer(r"\b(\w+)(?:\.With\(((?:[^()]|\([^()]*\))*)\))?\.Mount\(", l):
            parent = local(m.group(1), i)
            if parent not in routers:
                continue
            args, close = _call_args(text, lo + m.end() - 1)
            if not args or len(args) < 2 or literal(args[0][1]) is None:
                continue
            prefix, expr = literal(args[0][1]), args[1][1]
            mw = _split_top(m.group(2)) if m.group(2) else []
            expr, _ = unwrap(expr, mw)
            if local(expr, i) in routers:
                child = fac_alias.get(local(expr, i), (sf.path, local(expr, i)))
            else:
                fm = re.fullmatch(r"((?:\w+\.)*\w+)\(\s*\)", expr)
                fac = repo.factory(sf, fm.group(1), lo + m.start()) if fm else None
                child = (fac[0], fac[2]) if fac else None
            if not child:
                facts.add("unresolved", DET, _ev(sf, i), file=sf.path, detail=f"chi Mount of {expr[:60]} at {prefix} not resolved to a router")
                continue
            mount(i, parent, prefix, child[0], child[1], end_line(close))
            mw_controls(mw, i, end_line(close), router=child[1], ordered=False, router_file=child[0])
            unroot(*child)
        # gorilla r.PathPrefix("/api").Handler(sub)
        m = re.search(r"\b(\w+)\.PathPrefix\(\s*\"([^\"]*)\"\s*\)\.Handler\(", l)
        if m and local(m.group(1), i) in routers:
            args, close = _call_args(text, lo + m.end() - 1)
            handler_mount(i, local(m.group(1), i), args, end_line(close))
        for m in re.finditer(r"\b(\w+)\.(Use|Pre)\(", l):
            rl = local(m.group(1), i)
            if rl not in routers:
                continue
            args, close = _call_args(text, lo + m.end() - 1)
            pp = literal(args[0][1]) if args and re.match(r"[\"`]", args[0][1]) else None
            for _o, a in args or []:
                mp = _metrics_middleware_path(sf, a)
                if mp:
                    facts.add("entry_point", DET, _ev(sf, i, end_line(close)), file=sf.path, protocol="http", method="GET", path=mp, router=rl, route_controls=[], infrastructure=True, provided_by="prometheus middleware")
            mw_controls((args or [])[1 if pp is not None else 0:], i, end_line(close), router=rl, path_prefix=pp or None)
        # fiberprometheus p.RegisterAt(app, "/metrics"); ginprom.New(ginprom.Engine(r), ginprom.Path("/metrics"))
        m = re.search(r"\b(\w+)\.RegisterAt\(", l)
        if m:
            args, close = _call_args(text, lo + m.end() - 1)
            pm = re.search(r"\b" + re.escape(m.group(1)) + r"\s*:?=\s*(\w+)\.New\w*\(", pkg_text)
            if args and len(args) > 1 and pm and _prom_pkg(sf, pm.group(1)) and local(args[0][1], i) in routers and literal(args[1][1]):
                facts.add("entry_point", DET, _ev(sf, i, end_line(close)), file=sf.path, protocol="http", method="GET", path=literal(args[1][1]), router=local(args[0][1], i), route_controls=[], infrastructure=True, provided_by="prometheus middleware")
        m = re.search(r"\b(\w+)\.New\(", l)
        if m and (_prom_pkg(sf, m.group(1)) or "").endswith("/ginprom"):
            args, close = _call_args(text, lo + m.end() - 1)
            eng = next((re.search(r"Engine\(\s*(\w+)\s*\)", a) for _o, a in args or [] if re.search(r"Engine\(\s*(\w+)\s*\)", a)), None)
            pth = next((literal(pa.group(1)) for _o, a in args or [] for pa in [re.search(r"\.Path\(\s*(\"[^\"]*\")\s*\)", a)] if pa), None)
            if eng and local(eng.group(1), i) in routers:
                facts.add("entry_point", DET, _ev(sf, i, end_line(close)), file=sf.path, protocol="http", method="GET", path=pth or "/metrics", router=local(eng.group(1), i), route_controls=[], infrastructure=True, provided_by="prometheus middleware")
        # ---- routes
        with_mw = []
        wm = re.search(r"\b(\w+)\.With\(((?:[^()]|\([^()]*\))*)\)\.", l)
        lr = l
        if wm:                                   # chi r.With(mw...).Get(...): route-level middleware
            with_mw = _split_top(wm.group(2))
            lr = l[:wm.start()] + wm.group(1) + "." + l[wm.end():]
        m = ROUTE_RX.search(lr)
        if m and is_web and (local(m.group(1), i) in routers or m.group(1) in ("http", "r", "router", "mux", "e", "app", "g")):
            recv, verb, path, rest = m.groups()
            if recv == "http" and verb not in ("HandleFunc", "Handle"):
                continue
            rl = local(recv, i)
            if rl not in routers:
                add_router(rl, i, recv == "http")
            p = l.find("." + verb + "(", (wm.end() - 1) if wm else m.start())
            args, close = _call_args(text, lo + p + len(verb) + 1) if p >= 0 else (None, None)
            if args is None:                     # unbalanced: fall back to this line's text
                hpart = re.sub(r"\)\s*\.Methods\(.*$", "", rest).rstrip(") ")
                args = [(0, path)] + [(0, a) for _, a in _split_top(hpart)]
                tail = rest
            else:
                tail = text[close + 1:close + 400].split("\n")[0]
            if verb in ("HandleFunc", "Handle") and handler_mount(i, rl, args[1:], end_line(close)):
                continue
            mm = re.match(r"\s*\.Methods\(([^)]*)\)", tail)
            methods = [x.upper() for x in re.findall(r"(?:http\.Method|\")(\w+)", mm.group(1))] if mm else ([verb.upper()] if verb.upper() in VERBS else ["ANY"])
            g122 = re.match(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|CONNECT|TRACE)\s+(\S*)$", path)
            if g122 and verb in ("HandleFunc", "Handle"):     # Go 1.22 ServeMux: "GET /items/{id}" and "POST example.com/x"
                methods, path = [g122.group(1)], g122.group(2)
                path = path[path.index("/"):] if "/" in path and not path.startswith("/") else path
            path = re.sub(r"\{(\w+)\.\.\.\}", r"{\1}", path).replace("{$}", "") if verb in ("HandleFunc", "Handle") else path
            if "GET" in methods and "HEAD" in methods:
                methods.remove("HEAD")
            rargs = args[1:]
            if (fw.get(rl) or fw.get(recv) or (file_fw if rl not in fw else None)) == "echo":
                hpos, handler, mws = (rargs[0][0], rargs[0][1], rargs[1:]) if rargs else (None, "", [])   # e.GET(path, h, m...)
            else:
                hpos, handler, mws = (rargs[-1][0], rargs[-1][1], rargs[:-1]) if rargs else (None, "", [])
            mw_all = list(with_mw)
            handler, _ = unwrap(handler, mw_all)
            controls = mw_controls(mw_all + mws, i, end_line(close))
            if handler.startswith("func"):
                # inline handler: its span runs to the matching closing brace
                bo = text.find("{", hpos) if hpos else -1
                bc = _match_close(text, bo) if bo >= 0 else None
                attrs = dict(handler_span=(i, sf.line_of_offset(bc) if bc is not None else i))
            else:
                attrs = dict(handler_ref=handler.split("(")[0][:120])
            for meth in methods:
                facts.add("entry_point", DET, _ev(sf, i), file=sf.path, protocol="http", method=meth, path=path, router=rl, route_controls=controls, **attrs)
        # ---- database/sql and other clients
        m = re.search(r"\bsql\.Open\(\s*\"(\w+)\"", l)
        if m:
            tech = {"postgres": "postgres", "pgx": "postgres", "mysql": "mysql", "sqlite3": "sqlite", "sqlite": "sqlite", "sqlserver": "mssql", "mssql": "mssql"}.get(m.group(1), "sql")
            facts.add("store_access", DET, _ev(sf, i), file=sf.path, technology=tech, operation="client_init", package="database/sql")
    # ---- statements: GORM chains, raw SQL, redis/mongo calls
    # a statement kept in a variable and run elsewhere (a helper, Prepare): query := `SELECT ... FROM article`
    if repo.sql_tech and re.search(r'"database/sql"|sqlx|pgx|"gorm\.io|jinzhu/gorm', pkg_text):
        for qm in re.finditer(r"(?m)^[ \t]*(?:var\s+)?\w*(?:[qQ]uery|[sS]ql|[sS]tmt|[sS]tatement)\w*\s*(?:string\s*)?:?=\s*(?:`([^`]*)`|\"((?:[^\"\\\n]|\\.)*)\")", sf.text):
            lit = qm.group(1) if qm.group(1) is not None else qm.group(2)
            if not re.match(r"\s*(SELECT|INSERT|UPDATE|DELETE|REPLACE|WITH)\b", lit, re.I):
                continue
            ln = sf.text.count("\n", 0, qm.start()) + 1 + (1 if sf.text[qm.start()] == "\n" else 0)
            for table, op in sql_tables(lit):
                facts.add("store_access", DET, _ev(sf, ln), file=sf.path, technology=repo.sql_tech, operation=op if op in ("read", "write") else "read", logical_name=table, method="sql variable")
    # squirrel / goqu, imported anywhere in the repository (a db wrapper package often holds the builder)
    builder = repo.builder_lib
    b_aliases = repo.lib_aliases(d, BUILDER_LIBS) if builder else set()

    def builder_stmt(t):
        """The statement is a squirrel/goqu chain: it ends in ToSql()/RunWith(db), or its root is the library
        (sq.Select(..)) or a value of it (psql := sq.StatementBuilder..; r.Builder typed squirrel.StatementBuilderType;
        var gdb *goqu.Database; q := sq.Select(..) then q = q.From(..))."""
        if re.search(r"\.(?:ToSql|ToSQL)\(\s*\)|\.RunWith\(", t):
            return True
        rm = re.match(r"\s*(?:return\s+|(?:[\w.*\[\]]+\s*,\s*)*[\w.*\[\]]+\s*:?=\s*)?([A-Za-z_][\w.\s]*?)\s*\.\s*\w+\s*\(", t)
        if not rm:
            return False
        root = re.sub(r"\s+", "", rm.group(1)).rstrip(".")
        if root.split(".")[0] in b_aliases:
            return True
        return re.fullmatch(r"[A-Za-z_][\w.]*", root) is not None and repo.lib_receiver(d, root, BUILDER_LIBS, None, None)

    for start, t in stmts:
        if t.strip().startswith("//"):
            continue
        if builder and builder_stmt(t):
            # squirrel / goqu builders: Select(cols).From("t"), Insert("t"), Update("t"), Delete("t"), Replace("t");
            # goqu From("t").Update(): the table is named by the builder, the SQL text is built at run time
            tabs = []
            for bm in re.finditer(r"\.\s*(From|Insert|Update|Delete|Replace|Into|Join|LeftJoin|RightJoin|InnerJoin|FullJoin|CrossJoin)\(\s*(?:goqu\.[IT]\(\s*)?\"([A-Za-z_][\w.]*)", t):
                tabs.append((bm.group(1), bm.group(2).split(".")[-1]))
            if tabs:
                writes = re.search(r"\.\s*(?:Insert|Update|Delete|Replace)\(", t)
                for meth, table in dict.fromkeys(tabs):
                    op = "write" if meth in ("Insert", "Update", "Delete", "Replace", "Into") or (meth == "From" and writes) else "read"
                    facts.add("store_access", DET, _ev(sf, start), file=sf.path, technology=repo.sql_tech, operation=op, logical_name=table, method="query builder")
                continue
        m = re.search(r"\b\w+\." + SQL_METHODS + r"\(\s*" + CTX_ARG + r"(?:&\w+,\s*)?[\"`]([^\"`]*)", t)
        if not m or not SQL_KW.search(m.group(1)):   # the statement held in a variable: query := "SELECT ... FROM " + table
            mv = re.search(r"\b\w+\." + SQL_METHODS + r"\(([^;]*)", t)
            if mv:
                before = sf.text[:starts[start - 1]]
                for var in re.findall(r"(?:^|,)\s*&?(\w+)\s*(?=[,)])", mv.group(1))[:3]:
                    ma = None
                    for ma in re.finditer(r"\b" + re.escape(var) + r"\s*:?=\s*[\"`]([^\"`]*)", before):
                        pass
                    if ma and SQL_KW.search(ma.group(1)):
                        m = ma
                        break
        if m and SQL_KW.search(m.group(1)):
            facts.add("store_access", DET, _ev(sf, start), file=sf.path, technology=repo.sql_tech, operation=sql_operation(m.group(1)), logical_name=sql_table(m.group(1)), method="sql")
            continue
        bm = re.search(r"\.New(Select|Insert|Update|Delete)\(\)", t) if "uptrace/bun" in pkg_text else None
        if bm:                                    # bun: db.NewSelect().Model(x).Relation("Y")
            operation = "read" if bm.group(1) == "Select" else "write"
            sc = scope_of(start)
            body = "\n".join(lines[sc[0] - 1:sc[1]]) if sc else t
            models = []
            for arg in re.findall(r"\.\s*Model\(\s*((?:\([^()]*\)|[^()])*)\)", t):
                tm = re.search(r"\(\*(?:\w+\.)?(\w+)\)\(nil\)", arg) or re.search(r"&?\[?\]?(?:\w+\.)?([A-Z]\w*)\{", arg)
                name = tm.group(1) if tm else None
                if not name:
                    var = arg.strip().lstrip("&*")
                    vm = re.search(r"\bvar\s+" + re.escape(var) + r"\s+\[?\]?\*?(?:\w+\.)?(\w+)", body) or re.search(r"\b" + re.escape(var) + r"\s*:=\s*&?\[?\]?(?:\w+\.)?(\w+)\{", body) or \
                         re.search(r"^\s*" + re.escape(var) + r"\s+\[?\]?\*?(?:\w+\.)?([A-Z]\w*)\s*$", body, re.M) or \
                         (re.search(r"\b" + re.escape(var) + r"\s+\[?\]?\*?(?:\w+\.)?(\w+)", sc[4]) if sc and re.match(r"^\w+$", var) else None)
                    name = vm.group(1) if vm else None
                if name in repo.models and name not in models:
                    models.append(name)
            rel = []
            for fld in re.findall(r"\.\s*Relation\(\s*\"(\w+)", t):
                for own in models:
                    fm = re.search(r"^\s*" + re.escape(fld) + r"\s+\[?\]?\*?(?:\w+\.)?(\w+)", repo.models[own][2], re.M)
                    if fm and fm.group(1) in repo.models and fm.group(1) not in models:
                        rel.append(fm.group(1))
            tables = re.findall(r"\.\s*(?:Table|TableExpr|ModelTableExpr)\(\s*\"(\w+)", t)
            if not models and not tables and ".Model(" not in t.replace(" ", ""):
                continue                          # SELECT 1 and other table-less expressions (connection checks)
            for mdl in models + [x for x in tables if x not in models] or [None]:
                facts.add("store_access", DET, _ev(sf, start), file=sf.path, technology=repo.sql_tech, operation=operation, logical_name=mdl, method="New" + bm.group(1))
            for mdl in dict.fromkeys(rel):
                facts.add("store_access", DET, _ev(sf, start), file=sf.path, technology=repo.sql_tech, operation="read", logical_name=mdl, method="Relation")
            continue
        if uses_gorm and re.search(r"\b(db|tx|DB|database|conn|query)\w*\b[^;]*\.(" + "|".join(GORM_OPS) + r")\(", t):
            ops = [o for o in re.findall(r"\.(\w+)\(", t) if o in GORM_OPS]
            kinds = [GORM_OPS[o] for o in ops if GORM_OPS[o]]
            if not kinds:
                continue
            operation = "write" if "write" in kinds else "read"
            sc = scope_of(start)
            body = "\n".join(lines[sc[0] - 1:sc[1]]) if sc else t
            models = [x for x in re.findall(r"&?\b([A-Z]\w*)\{", t) if x in repo.models] + [x for x in re.findall(r"\bModel\(\s*&?(\w+)\b", t) if x in repo.models]
            if not models:
                for var in re.findall(r"&(\w+)\b", t) + re.findall(r"\((\w+)\)", t):
                    vm = re.search(r"\bvar\s+" + re.escape(var) + r"\s+\[?\]?\*?(?:\w+\.)?(\w+)", body) or re.search(r"\b" + re.escape(var) + r"\s*:=\s*&?\[?\]?(?:\w+\.)?(\w+)\{", body) or \
                         re.search(r"^\s*" + re.escape(var) + r"\s+\[?\]?\*?(?:\w+\.)?([A-Z]\w*)\s*$", body, re.M) or \
                         (re.search(r"\b" + re.escape(var) + r"\s+\[?\]?\*?(?:\w+\.)?(\w+)", sc[4]) if sc else None)
                    if vm and vm.group(1) in repo.models:
                        models.append(vm.group(1))
            if not models and sc:   # method on a model receiver: func (u UserModel) following(...)
                rm = re.search(r"^func\s+\(\s*\w+\s+\*?(\w+)\s*\)\s*" + re.escape(sc[2]) + r"\(", sf.text, re.M)
                if rm and rm.group(1) in repo.models and re.search(r"\(\s*&?" + r"(?:self|\w)\w*\s*\)", t):
                    models.append(rm.group(1))
            # Preload("Tags") / Association("Tags"): the related model's table and, for many2many, the join table
            related = []
            for kind_, fld, nested in re.findall(r"\.\s*(Preload|Association)\(\s*\"(\w+)((?:\.\w+)*)", t):
                owners = [x for x in dict.fromkeys(models)] + [x for x in sorted(repo.models) if x not in models]
                had_model = bool(models)
                # Preload("Comments.User"): walk the path through the related models
                cur = next((o for o in owners if re.search(r"^\s*" + re.escape(fld) + r"\s+\[?\]?\*?(?:\w+\.)?(\w+)", repo.models[o][2], re.M)), None)
                for seg in [fld] + [x for x in nested.split(".") if x]:
                    fm = re.search(r"^\s*" + re.escape(seg) + r"\s+\[?\]?\*?(?:\w+\.)?(\w+)", repo.models[cur][2], re.M) if cur in repo.models else None
                    if not fm or fm.group(1) not in repo.models:
                        break
                    if seg != fld:
                        related.append((fm.group(1), "read"))
                    cur = fm.group(1)
                for own in owners:
                    fm = re.search(r"^\s*" + re.escape(fld) + r"\s+\[?\]?\*?(?:\w+\.)?(\w+)([^\n]*)", repo.models[own][2], re.M)
                    if not fm:
                        continue
                    rop = "write" if kind_ == "Association" and re.search(r"\.(Append|Replace|Delete|Clear)\(", t) else "read"
                    if fm.group(1) in repo.models:
                        related.append((fm.group(1), "read" if "many2many" in fm.group(2) else rop))
                    jm = re.search(r"many2many:(\w+)", fm.group(2))
                    if jm:
                        related.append((jm.group(1), rop))
                    if not had_model and own not in models:
                        models.append(own)
                    break
            for mdl in list(dict.fromkeys(models)) or [None]:
                facts.add("store_access", DET, _ev(sf, start), file=sf.path, technology=repo.sql_tech, operation=operation, logical_name=mdl, method=ops[-1])
            for rel, rop in dict.fromkeys(related):
                if rel not in models:
                    facts.add("store_access", DET, _ev(sf, start), file=sf.path, technology=repo.sql_tech, operation=rop, logical_name=rel, method="association")
            continue
        m = re.search(r"\b(\w+)\.(HGet|HSet|HGetAll|Get|Set|SetNX|Incr|Decr|Del|Expire|LPush|RPush|LRange|SAdd|SMembers|Publish|Subscribe)\(", t)
        if m and re.search(r"\b(redis|rdb|cache)\w*", m.group(1), re.I) and "redis" in pkg_text:
            facts.add("store_access", DET, _ev(sf, start), file=sf.path, technology="redis", operation="read" if m.group(2) in ("HGet", "HGetAll", "Get", "LRange", "SMembers", "Subscribe") else "write", logical_name=None, method=m.group(2))
            continue
        m = re.search(r"\.Collection\(\s*\"(\w+)\"\s*\)[^;]*\.(InsertOne|InsertMany|FindOne|Find|UpdateOne|UpdateMany|DeleteOne|DeleteMany|Aggregate|CountDocuments|ReplaceOne)\(", t)
        if m:
            facts.add("store_access", DET, _ev(sf, start), file=sf.path, technology="mongodb", operation="read" if m.group(2) in ("FindOne", "Find", "Aggregate", "CountDocuments") else "write", logical_name=m.group(1), method=m.group(2))
