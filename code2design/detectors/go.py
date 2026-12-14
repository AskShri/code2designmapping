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
# the methods that give a JetStream value from a NATS one: the context, and a stream made or looked up through it
_JS_DERIVED = ("JetStream", "CreateStream", "CreateOrUpdateStream", "UpdateStream", "Stream")
STORE_IMPORTS = [("github.com/go-redis/redis", "redis"), ("github.com/redis/go-redis", "redis"), ("github.com/gomodule/redigo", "redis"), ("go.mongodb.org/mongo-driver", "mongodb"), ("github.com/jackc/pgx", "postgres"),
                 ("github.com/lib/pq", "postgres"), ("gorm.io/driver/postgres", "postgres"), ("gorm.io/driver/mysql", "mysql"), ("github.com/go-sql-driver/mysql", "mysql"), ("gorm.io/driver/sqlite", "sqlite"),
                 ("github.com/mattn/go-sqlite3", "sqlite"), ("github.com/glebarez/sqlite", "sqlite"), ("gorm.io/driver/sqlserver", "mssql"), ("cloud.google.com/go/storage", "gcs"), ("github.com/aws/aws-sdk-go-v2/service/s3", "s3"),
                 ("github.com/aws/aws-sdk-go/service/s3", "s3"), ("github.com/aws/aws-sdk-go-v2/service/dynamodb", "dynamodb"), ("github.com/segmentio/kafka-go", "kafka"), ("github.com/IBM/sarama", "kafka"),
                 ("github.com/Shopify/sarama", "kafka"), ("github.com/streadway/amqp", "rabbitmq"), ("github.com/rabbitmq/amqp091-go", "rabbitmq"), ("github.com/nats-io/nats.go", "nats"),("github.com/elastic/go-elasticsearch", "elasticsearch"),
                 ("cloud.google.com/go/alloydbconn", "postgres"), ("gorm.io/gorm", "sql"), ("github.com/jinzhu/gorm", "sql"), ("github.com/jmoiron/sqlx", "sql"), ("database/sql", "sql")]
SDK_IMPORTS = [("github.com/stripe/stripe-go", ("Stripe API", "api.stripe.com", "system")), ("cloud.google.com/go/profiler", ("Google Cloud Profiler", None, "system")), ("go.opentelemetry.io/otel/exporters/otlp", ("OTLP collector", None, "system")),
               ("github.com/sendgrid/sendgrid-go", ("SendGrid API", "api.sendgrid.com", "system")), ("github.com/sashabaranov/go-openai", ("OpenAI API", "api.openai.com", "llm_api")),
               ("github.com/anthropics/anthropic-sdk-go", ("Anthropic API", "api.anthropic.com", "llm_api")), ("cloud.google.com/go/vertexai", ("Google Vertex AI", None, "llm_api")),
               ("github.com/google/generative-ai-go", ("Google Gemini API", "generativelanguage.googleapis.com", "llm_api")), ("github.com/twilio/twilio-go", ("Twilio API", "api.twilio.com", "system")),
               # clients of fixed public APIs: rollbar-go posts to api.rollbar.com, go-github to api.github.com, ...
               ("github.com/rollbar/rollbar-go", ("Rollbar API", "api.rollbar.com", "system")), ("github.com/google/go-github", ("GitHub API", "api.github.com", "system")),
               ("github.com/getsentry/sentry-go", ("Sentry", None, "system")), ("github.com/bugsnag/bugsnag-go", ("Bugsnag API", "notify.bugsnag.com", "system")),
               ("github.com/slack-go/slack", ("Slack API", "slack.com", "system")),
               # autocert obtains certificates from Let's Encrypt (its default ACME directory) during TLS handshakes
               ("golang.org/x/crypto/acme/autocert", ("Let's Encrypt (ACME)", "acme-v02.api.letsencrypt.org", "system")), ("github.com/caddyserver/certmagic", ("Let's Encrypt (ACME)", "acme-v02.api.letsencrypt.org", "system"))]
# SDKs whose network use belongs to the process (a TLS listener fetching certificates), not to the function that sets them up
PROCESS_SDKS = {"golang.org/x/crypto/acme/autocert", "github.com/caddyserver/certmagic"}
# golang.org/x/oauth2/<provider>: the Endpoint of a provider package; Config.Exchange / Client / TokenSource talk to it
OAUTH2_PROVIDERS = {"github": ("GitHub", "github.com"), "google": ("Google", "oauth2.googleapis.com"), "facebook": ("Facebook", "graph.facebook.com"),
                    "microsoft": ("Microsoft", "login.microsoftonline.com"), "gitlab": ("GitLab", "gitlab.com"), "bitbucket": ("Bitbucket", "bitbucket.org"),
                    "slack": ("Slack", "slack.com"), "linkedin": ("LinkedIn", "www.linkedin.com"), "amazon": ("Amazon", "api.amazon.com"),
                    "spotify": ("Spotify", "accounts.spotify.com"), "twitch": ("Twitch", "id.twitch.tv"), "paypal": ("PayPal", "api.paypal.com")}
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


def _open_raw(s):
    """True when s ends inside a Go raw string literal (a backtick opened and not closed)."""
    j = 0
    while j < len(s):
        k = _skip(s, j)
        if k is not None:
            if s[j] == "`" and s.find("`", j + 1) < 0:
                return True
            j = k
            continue
        j += 1
    return False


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


_TOKEN_RX = re.compile(r'"(?:[^"\\\n]|\\.)*"?|\'(?:[^\'\\\n]|\\.)*\'?|`[^`]*`?|//[^\n]*|/\*.*?(?:\*/|\Z)', re.S)


def _blank(m):
    tok = m.group(0)
    if tok[0] == "/":
        return re.sub(r"[^\n]", " ", tok)
    end = tok[-1] if len(tok) > 1 and tok[-1] == tok[0] else ""
    return tok[0] + re.sub(r"[^\n]", " ", tok[1:len(tok) - len(end)]) + end


def _masked(text):
    """The text with comments and the contents of string and rune literals blanked: same length, same lines, so
    offsets stay valid. Code that is commented out or quoted is not code."""
    return _TOKEN_RX.sub(_blank, text)


_BLOCK_KW = re.compile(r"\b(?:if|else|for|switch|select|func)\b")
_CTRL_KW = re.compile(r"\b(?:if|else|for|switch|select)\b")


def _block_depth(mt, start, off, rx=_BLOCK_KW):
    """How many blocks (bodies of if/else/for/switch/select and, with the default rx, func literals) are open at
    `off`, counted from `start` in masked text. The braces of composite literals are not blocks: a brace opens a
    block when a block keyword stands between the previous brace and it."""
    stack, last = [], start
    for m in re.finditer(r"[{}]", mt[start:off]):
        j = start + m.start()
        if mt[j] == "{":
            stack.append(bool(rx.search(mt, last, j)))
        elif stack:
            stack.pop()
        last = j + 1
    return sum(stack)


def _stmt_end(mt, i):
    """Index where the expression starting at i ends in masked text: the first newline, `;` or closing bracket
    outside any bracket opened after i."""
    depth, j = 0, i
    while j < len(mt):
        c = mt[j]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                return j
            depth -= 1
        elif c in "\n;" and depth == 0:
            return j
        j += 1
    return j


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


_REJECT = re.compile(r"\bhttp\.(?:Error|Redirect|NotFound)\(|\.WriteHeader\(|\bStatus(?:Unauthorized|Forbidden)\b|\b(?:401|403)\b|\b\w*[Ee]rror\w*\(\s*\w+\s*,|\.(?:AbortWithStatus\w*|JSON|String)\(")
_PASS = re.compile(r"\.ServeHTTP\(|\bnext\s*\(")


def _mw_passes_through(repo, sf, name, offset):
    """True when a net/http middleware (func(next http.Handler) http.Handler, a project function or method) only
    loads identity: its handler ends by calling next unconditionally and no top-level branch writes a rejection
    and returns, so a request without credentials still reaches the route (session loading, optional auth)."""
    hit = repo.callee(sf, name, offset)
    if hit is None:
        return False
    hsf, hm = hit
    mt = repo.masked(hsf)
    end = _match_close(mt, hm.end() - 1)
    if end is None:
        return False
    lm = re.compile(r"\bfunc\s*\(\s*\w+\s+http\.ResponseWriter").search(mt, hm.end(), end)
    if lm is None:
        return False
    bo = mt.find("{", lm.end())
    bc = _match_close(mt, bo) if 0 <= bo < end else None
    if bc is None:
        return False
    body, j, tail = mt[bo + 1:bc], 0, 0
    while j < len(body):
        if body[j] == "{":
            close = _match_close(body, j)
            if close is None:
                return False
            blk = body[j + 1:close]
            # a branch that rejects: writes an error, status or redirect and returns without calling next
            top = re.sub(r"\{[^{}]*\}", "", blk)
            while re.search(r"\{[^{}]*\}", top):
                top = re.sub(r"\{[^{}]*\}", "", top)
            # an `if`/`else` branch that returns without calling next ends the request there whatever it writes
            # (a helper such as unauthorized(w), w.Write, nothing at all): the middleware blocks
            hdr = body[max(body.rfind("\n", 0, j), body.rfind("}", 0, j)) + 1:j]
            branch = bool(re.match(r"\s*(?:if\b|else\b)", hdr))
            if not _PASS.search(blk) and re.search(r"\breturn\b", top) and (branch or _REJECT.search(blk)):
                return False
            j = tail = close + 1
            continue
        j += 1
    return bool(_PASS.search(body[tail:])) and not re.search(r"\breturn\b", body[tail:].split("ServeHTTP")[0])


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
        # generated gRPC code (*.pb.go is not analyzed as source): its constants (<Svc>_<Method>_FullMethodName),
        # ServiceDesc tables and <Svc>Server interfaces describe the services
        gen = {}
        for sf in idx.files.values():
            if sf.lang == "go" and sf.path.endswith(".pb.go"):
                gen.setdefault(os.path.dirname(sf.path), []).append(sf.text)
        self.gen_text = {d: "\n".join(t) for d, t in gen.items()}
        self.const_text = {d: self.pkg_text.get(d, "") + "\n" + self.gen_text.get(d, "") for d in set(self.pkg_text) | set(self.gen_text)}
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

    def masked(self, sf):
        cache = self.__dict__.setdefault("_masked_cache", {})
        if sf.path not in cache:
            cache[sf.path] = _masked(sf.text)
        return cache[sf.path]

    def find_func(self, d, name, recv_type=None):
        """(file, header match) of the function or method `name` declared in package dir d, or None."""
        for sf in sorted(self.files, key=lambda f: f.path):
            if os.path.dirname(sf.path) != d or name not in sf.text:
                continue
            for m in _FUNC_HDR.finditer(sf.text):
                if m.group(3) == name and (recv_type is None or m.group(2) == recv_type):
                    return sf, m
        return None

    def callee(self, sf, expr, offset):
        """(file, header match) of the project function a call expression names: F, pkg.F, or recv.chain.M."""
        parts = expr.split(".")
        d = os.path.dirname(sf.path)
        if len(parts) == 1:
            return self.find_func(d, parts[0])
        if len(parts) == 2 and parts[0] in sf.go_imports:
            tdir = sf.go_imports[parts[0]]
            return self.find_func(tdir, parts[1]) if tdir is not None else None
        t = self.chain_type(sf, parts[:-1], offset)
        if t:
            return self.find_func(t[0], parts[-1], t[1])
        owners = self.method_owners(parts[-1])
        if len(owners) == 1:                  # the receiver's type is not known, but only one type has such a method
            od, ot = next(iter(owners))
            return self.find_func(od, parts[-1], ot)
        return None

    def method_owners(self, name):
        """{(dir, type)} of the project types that declare a method `name`."""
        if "_methods" not in self.__dict__:
            self._methods = {}
            for sf in self.files:
                for m in _FUNC_HDR.finditer(sf.text):
                    if m.group(2):
                        self._methods.setdefault(m.group(3), set()).add((os.path.dirname(sf.path), m.group(2)))
        return self._methods.get(name, set())

    def iface_declares(self, t, name):
        """True when (dir, type) is an interface type that declares method `name`; None when it is not an interface."""
        text = self.pkg_text.get(t[0], "")
        m = re.search(r"^\s*(?:type\s+)?" + re.escape(t[1]) + r"\s+interface\s*\{", text, re.M)
        if not m:
            return None
        close = _match_close(text, m.end() - 1)
        return bool(re.search(r"(?:^|[{;\n])\s*" + re.escape(name) + r"\(", text[m.end() - 1:close or len(text)]))

    def field_owners(self, d, field):
        """Names of the structs of package d that declare a field `field`."""
        text, out = self.pkg_text.get(d, ""), set()
        for m in re.finditer(r"\b(\w+)\s+struct\s*\{", text):
            close = _match_close(text, m.end() - 1)
            if re.search(r"(?:^|[{;\n])\s*(?:\w+\s*,\s*)*" + re.escape(field) + r"\s*(?:,\s*\w+\s*)*\s+[\w*\[\].]", text[m.end() - 1:close or len(text)]):
                out.add(m.group(1))
        return out

    def _receiver_is(self, csf, open_idx, func, d, recv_type):
        """Whether the call `<receiver>.func(` whose "(" is at open_idx is a call of the method func of (d, recv_type):
        True when the receiver is of that type or of an interface declaring the method, False when it is of another
        type, a package or a library value, None when its type is not known."""
        text = csf.text
        dot = open_idx - len(func) - 1
        while dot >= 0 and text[dot] in " \t\n":
            dot -= 1
        if dot < 0 or text[dot] != ".":
            return False
        head = text[max(0, dot - 300):dot].rstrip()
        t = None
        cm = re.search(r"((?:[A-Za-z_]\w*\.)*[A-Za-z_]\w*)\((?:[^()]|\([^()]*\))*\)$", head)
        im = re.search(r"(?<![\w.)\]])((?:[A-Za-z_]\w*\s*\.\s*)*[A-Za-z_]\w*)$", head)
        if cm:                                # mq.NewConsumer(ch).Run(): the type the constructor returns
            parts = cm.group(1).split(".")
            if len(parts) == 2 and parts[0] in csf.bindings and csf.go_imports.get(parts[0]) is None:
                return False
            hit = self.callee(csf, cm.group(1), open_idx)
            rm = re.match(r"\s*\(?\s*\*?(?:(\w+)\.)?(\w+)", hit[1].group(5)) if hit else None
            if rm and rm.group(2) not in ("error", "string", "int", "bool"):
                hsf = hit[0]
                t = ((hsf.go_imports.get(rm.group(1)) if rm.group(1) else os.path.dirname(hsf.path)), rm.group(2))
                t = t if t[0] is not None else None
        elif im:
            chain = re.sub(r"\s+", "", im.group(1)).split(".")
            if chain[0] in csf.bindings and not self.var_type(csf, chain[0], open_idx):
                return False                  # pkg.Start(..): a package function, or a library value (http.DefaultClient.Do)
            t = self.chain_type(csf, chain, open_idx)
            if not t:
                # a value of a library type (e := echo.New(); var srv *http.Server) is not a project receiver
                fh = None
                for fh in _FUNC_HDR.finditer(text, 0, open_idx):
                    pass
                seg = text[fh.start() if fh else 0:open_idx]
                v, am = re.escape(chain[0]), None
                for am in re.finditer(r"\b" + v + r"\s*(?:,\s*\w+\s*)*:?=\s*&?(\w+)\.\w+\s*[({]|\b" + v + r"\s+\*?(\w+)\.[A-Z]\w*", seg):
                    pass
                alias = (am.group(1) or am.group(2)) if am else None
                if len(chain) == 1 and alias in csf.bindings and csf.go_imports.get(alias) is None:
                    return False
        if not t:
            return None
        if t == (d, recv_type):
            return True
        if not self.iface_declares(t, func):
            return False
        if im and not cm:                     # a.Bus.Start(..): the field holds an interface; what is stored in it?
            chain = re.sub(r"\s+", "", im.group(1)).split(".")
            owner = self.chain_type(csf, chain[:-1], open_idx) if len(chain) > 1 else None
            if owner:
                held = self.field_value_types(owner, chain[-1])
                if held and None not in held and (d, recv_type) not in held:
                    return False              # every value stored there is of another type
        return True

    def expr_type(self, sf, expr, off):
        """(dir, type) of a simple expression: &pkg.T{..} / T{..}, a project constructor call, a variable chain.
        None when not known."""
        e = expr.strip()
        lm = re.match(r"&?\s*(?:(\w+)\.)?([A-Za-z_]\w*)\s*\{", e)
        if lm:
            d = sf.go_imports.get(lm.group(1)) if lm.group(1) else os.path.dirname(sf.path)
            return (d, lm.group(2)) if d is not None else None
        cm = re.match(r"((?:[A-Za-z_]\w*\.)*[A-Za-z_]\w*)\s*\(", e)
        if cm:
            hit = self.callee(sf, cm.group(1), off)
            rm = re.match(r"\s*\(?\s*\*?(?:(\w+)\.)?(\w+)", hit[1].group(5)) if hit else None
            if not rm or rm.group(2) in ("error", "string", "int", "bool"):
                return None
            d = hit[0].go_imports.get(rm.group(1)) if rm.group(1) else os.path.dirname(hit[0].path)
            if d is None:
                return None
            t = (d, rm.group(2))
            return None if self.iface_declares(t, "") is not None else t    # a constructor returning an interface
        im = re.fullmatch(r"(?:[A-Za-z_]\w*\.)*[A-Za-z_]\w*", e)
        if im:
            t = self.chain_type(sf, e.split("."), off)
            return None if t and self.iface_declares(t, "") is not None else t
        return None

    def field_value_types(self, owner, field):
        """The concrete types of the values code stores in field `field` of struct `owner` (dir, type): keys of its
        composite literals and assignments x.field = v through values of that type. A list holding None for a value
        whose type is not known; empty when nothing is found."""
        key = (owner, field)
        cache = self.__dict__.setdefault("_field_value_types", {})
        if key in cache:
            return cache[key]
        out = cache[key] = []
        for psf in sorted(self.files, key=lambda f: f.path):
            if field not in psf.text:
                continue
            pmt = self.masked(psf)
            for km in re.finditer(r"[{,]\s*" + re.escape(field) + r"\s*:\s*", pmt):
                lb = pmt.rfind("{", 0, km.start() + 1)
                tm = re.search(r"(?:(\w+)\.)?(\w+)\s*$", pmt[:lb])
                tdir = (psf.go_imports.get(tm.group(1)) if tm and tm.group(1) else os.path.dirname(psf.path))
                if not tm or (tdir, tm.group(2)) != owner:
                    continue
                first = _split_top(psf.text[km.end():_stmt_end(pmt, km.end())], km.end())
                if first:
                    v = first[0][1].strip().rstrip("}").strip()
                    out.append(self.expr_type(psf, v, first[0][0]))
            for am in re.finditer(r"(?<![\w.])((?:\w+\.)*\w+)\." + re.escape(field) + r"\s*=(?!=)[ \t]*", pmt):
                if self.chain_type(psf, am.group(1).split("."), am.start()) != owner:
                    continue
                first = _split_top(psf.text[am.end():_stmt_end(pmt, am.end())], am.end())
                out.append(self.expr_type(psf, first[0][1], first[0][0]) if first else None)
        return out

    def call_sites(self, d, recv_type, func):
        """[(file, offset of the "(")] of the calls of the function or method `func` declared in package dir d.
        A method call counts when its receiver is of the method's type or of an interface that declares it (the
        caller's package need not import the implementation); a receiver whose type is not known counts only when
        no other project type has a method of that name."""
        key = (d, recv_type, func)
        cache = self.__dict__.setdefault("_call_sites", {})
        if key in cache:
            return cache[key]
        out = cache[key] = []
        unique = recv_type and self.method_owners(func) <= {(d, recv_type)}
        for csf in sorted(self.files, key=lambda f: f.path):
            if func not in csf.text:
                continue
            cd = os.path.dirname(csf.path)
            aliases = [a for a, dd in csf.go_imports.items() if dd == d and dd != cd]
            if recv_type:
                pat = r"\.\s*" + re.escape(func) + r"\("
            elif cd == d:
                pat = r"(?<![\w.])" + re.escape(func) + r"\("
            elif aliases:
                pat = r"\b(?:" + "|".join(re.escape(a) for a in aliases) + r")\." + re.escape(func) + r"\("
            else:
                continue
            mt = self.masked(csf)
            for m in re.finditer(pat, mt):
                if re.fullmatch(r"\s*func\s*(?:\([^)]*\)\s*)?", mt[mt.rfind("\n", 0, m.start()) + 1:m.start()]):
                    continue                          # the declaration itself
                if recv_type:
                    ok = self._receiver_is(csf, m.end() - 1, func, d, recv_type)
                    if ok is False or (ok is None and not unique):
                        continue
                out.append((csf, m.end() - 1))
        return out

    def referenced(self, name):
        """True when a function or method name is used anywhere in the analyzed code besides its declaration."""
        rx = re.compile(r"(?<!func )(?<!\) )\b" + re.escape(name) + r"\b(?!\s*\(\s*\)\s*\{)")
        for sf in self.files:
            if name not in sf.text:
                continue
            mt = self.masked(sf)
            for m in rx.finditer(mt):
                if not re.fullmatch(r"\s*func\s*(?:\([^)]*\)\s*)?", mt[mt.rfind("\n", 0, m.start()) + 1:m.start()]):
                    return True
        return False

    def _env_helper(self, sf, name, offset):
        """True when `name` is a project function that reads the env var named by its first parameter:
        func getEnv(key, def string) string { if v := os.Getenv(key); v != "" { return v }; return def }."""
        hit = self.callee(sf, name, offset) if re.fullmatch(r"(?:\w+\.)?\w+", name) else None
        if not hit:
            return False
        hsf, hm = hit
        params = [p.split()[0] for _o, p in _split_top(hm.group(4)) if p.split()]
        close = _match_close(hsf.text, hm.end() - 1)
        body = hsf.text[hm.end():close or hm.end()]
        return bool(params) and bool(re.search(r"\b(?:os\.(?:Getenv|LookupEnv)|viper\.GetString|syscall\.Getenv)\(\s*" + re.escape(params[0]) + r"\s*\)", body))

    def trace_value(self, sf, expr, offset, depth=0, dirs=(), sites=()):
        """The string a Go expression carries at `offset`: a literal, a constant, os.Getenv (also through a project
        helper getEnv("X", "default")), a config struct field with an env tag (its value from .env / compose), or a
        parameter or struct field filled by the callers.
        -> [(value or None, env var or None, (dirs the value passed through, innermost first), (call sites it was
        passed at, innermost first: (file, offset of "(", callee dir, callee receiver type, callee name)))];
        [] when no caller in the analyzed code supplies it (the code is never started)."""
        d = os.path.dirname(sf.path)
        dirs = dirs + (d,) if d not in dirs else dirs
        expr = expr.strip().lstrip("&")
        lit = re.fullmatch(r"\"([^\"]*)\"|`([^`]*)`", expr)
        if lit:
            return [(lit.group(1) if lit.group(1) is not None else lit.group(2), None, dirs, sites)]
        em = re.fullmatch(r"os\.(?:Getenv|LookupEnv)\(\s*\"([A-Z0-9_]+)\"\s*\)", expr)
        if em:
            return [(self.env_value(em.group(1)), em.group(1), dirs, sites)]
        hm = re.fullmatch(r"((?:\w+\.)?\w+)\(\s*\"([A-Za-z0-9_.]+)\"\s*(?:,[^()]*)?\)", expr)
        if hm and depth <= 6 and self._env_helper(sf, hm.group(1), offset):
            return [(self.env_value(hm.group(2)), hm.group(2), dirs, sites)]
        if depth > 6 or not re.fullmatch(r"[A-Za-z_][\w.]*", expr):
            return [(None, None, dirs, sites)]
        parts = expr.split(".")
        fh = None
        for fh in _FUNC_HDR.finditer(sf.text, 0, offset):
            pass
        if len(parts) == 1:
            if fh is not None:
                params = [p.split()[0] for _o, p in _split_top(fh.group(4)) if p.split()]
                if expr in params:
                    return self._through_callers(d, fh.group(2), fh.group(3), params.index(expr), depth, dirs, sites)
                close = _match_close(sf.text, fh.end() - 1)
                body = sf.text[fh.end():close or len(sf.text)]
                am = None
                # the last assignment before the use; a comparison (queue == "", queue != x) is not one
                for am in re.finditer(r"\b" + re.escape(expr) + r"\s*(?:,\s*\w+\s*)*(?::=|=(?!=))\s*([^\n;]+)", body[:max(0, offset - fh.end())]):
                    pass
                if am and not am.group(1).strip().startswith(("make(", "func")):
                    return self.trace_value(sf, am.group(1).strip(), fh.end() + am.start(1), depth + 1, dirs, sites)
            cm = re.search(r"^\s*(?:const\s+|var\s+)?" + re.escape(expr) + r"\s*(?:\w+\s*)?=\s*(\"[^\"]*\"|`[^`]*`)", self.const_text.get(d, ""), re.M)
            return [(cm.group(1)[1:-1], None, dirs, sites)] if cm else [(None, None, dirs, sites)]
        env = self.env_tag(parts)
        if env:
            return [(self.env_value(env), env, dirs, sites)]
        if len(parts) == 2 and parts[0] in sf.go_imports:        # pkg.Const
            tdir = sf.go_imports[parts[0]]
            cm = re.search(r"^\s*(?:const\s+|var\s+)?" + re.escape(parts[1]) + r"\s*(?:\w+\s*)?=\s*\"([^\"]*)\"", self.const_text.get(tdir, "") if tdir else "", re.M)
            return [(cm.group(1), None, dirs, sites)] if cm else [(None, None, dirs, sites)]
        # recv.field: the value the code stores in that field of the receiver's type (a key of a composite literal
        # of that type, or an assignment through a variable of that type). Another struct's same-named field is
        # another value.
        field, out = parts[-1], []
        rt = self.chain_type(sf, parts[:-1], offset)
        if rt is None:
            # the receiver's type is not known: only when one struct of the package has such a field
            owners = self.field_owners(d, field)
            if len(owners) != 1:
                return [(None, None, dirs, sites)]
            rt = (d, next(iter(owners)))
        td, typ = rt
        for psf in sorted(self.files, key=lambda f: f.path):
            if field not in psf.text:
                continue
            pd = os.path.dirname(psf.path)
            aliases = [a for a, dd in psf.go_imports.items() if dd == td and dd != pd]
            if pd == td:
                trx = r"(?<![\w.])" + re.escape(typ)
            elif aliases:
                trx = r"\b(?:" + "|".join(re.escape(a) for a in aliases) + r")\." + re.escape(typ)
            else:
                continue
            for m in re.finditer(trx + r"\s*\{", psf.text):
                ls = psf.text.rfind("\n", 0, m.start()) + 1
                if re.match(r"\s*(?:func|type)\b", psf.text[ls:m.start()]) or re.search(r"\bstruct\s*$", psf.text[ls:m.start()]):
                    continue                          # a function that returns the type, or its declaration
                args, _c = _call_args(psf.text, m.end() - 1)
                for off, a in args or []:
                    km = re.match(re.escape(field) + r"\s*:\s*(.+)$", a, re.S)
                    if km and km.group(1).strip() != expr:
                        out += self.trace_value(psf, km.group(1).strip(), off + km.start(1), depth + 1, dirs, sites)
            for m in re.finditer(r"(?<![\w.])((?:\w+\.)*\w+)\." + re.escape(field) + r"\s*=(?!=)\s*([^\n;]+)", psf.text):
                bt = self.chain_type(psf, m.group(1).split("."), m.start())
                if (bt != rt if bt else len(self.field_owners(td, field)) != 1) or m.group(2).strip() == expr:
                    continue
                out += self.trace_value(psf, m.group(2).strip(), m.start(2), depth + 1, dirs, sites)
        return out or [(None, None, dirs, sites)]

    def _through_callers(self, d, recv_type, func, pos, depth, dirs, sites=()):
        out, called = [], False
        for csf, open_idx in self.call_sites(d, recv_type, func):
            args, _c = _call_args(csf.text, open_idx)
            if args is None or len(args) <= pos:
                continue
            called = True
            out += self.trace_value(csf, args[pos][1], args[pos][0], depth + 1, dirs, sites + ((csf.path, open_idx, d, recv_type, func),))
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
        key = (d, recv, libs, ctors, derived, depth)
        cache = self.__dict__.setdefault("_lib_recv_cache", {})
        if key not in cache:
            cache[key] = self._lib_receiver(d, recv, libs, ctors, derived, depth)
        return cache[key]

    def _lib_receiver(self, d, recv, libs, ctors, derived, depth):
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
        """[(file, line, key, handler expr, offset)] for the literal keys code puts in a map[string]<typ> (named
        <pkg>.<typ> outside package d): routes["v1.task.create"] = r.createTask() and map literals {"k": h}."""
        out = []
        for sf in sorted(self.files, key=lambda f: f.path):
            if typ not in sf.text:
                continue
            aliases = [a for a, dd in sf.go_imports.items() if dd == d]
            alts = [r"(?:" + "|".join(re.escape(a) for a in aliases) + r")\." + re.escape(typ)] if aliases else []
            if os.path.dirname(sf.path) == d:
                alts.append(r"(?<![\w.])" + re.escape(typ))
            if not alts:
                continue
            trx = r"map\[string\]\*?(?:" + "|".join(alts) + r")\b"
            if not re.search(trx, sf.text):
                continue
            names = set(re.findall(r"\b(\w+)\s+" + trx, sf.text)) | set(re.findall(r"\b(\w+)\s*:?=\s*make\(\s*" + trx, sf.text))
            for n in sorted(names):
                for m in re.finditer(r"\b" + re.escape(n) + r"\[\s*\"([^\"]+)\"\s*\]\s*=\s*([^\n]+)", sf.text):
                    out.append((sf.path, sf.line_of_offset(m.start()), m.group(1), m.group(2).strip(), m.start()))
            for m in re.finditer(trx + r"\s*\{", sf.text):
                args, _c = _call_args(sf.text, m.end() - 1)
                for off, a in args or []:
                    km = re.match(r"\"([^\"]+)\"\s*:\s*(.+)$", a, re.S)
                    if km:
                        out.append((sf.path, sf.line_of_offset(off), km.group(1), km.group(2).strip(), off))
        return out

    def keys_at_sites(self, keys, sites):
        """The dispatch keys built by what one call along the consumer's name path passes: server.New(url, "x",
        handlers.Routes(db)) serves the keys Routes puts in its map, not those another server.New(.., BillingRoutes())
        is given. An argument is a call of a project function, a map literal, or a local variable assigned from one.
        None when no call site supplies any of the keys (the table is then not tied to one call)."""
        for path, open_idx, _d, _t, _f in sites:
            csf = self.by_path.get(path)
            args, _c = _call_args(csf.text, open_idx) if csf else (None, None)
            spans = []
            for off, a in args or []:
                a = a.strip().lstrip("&")
                if re.fullmatch(r"\w+", a):         # routes := handlers.Routes(db); server.New(.., routes)
                    fh = None
                    for fh in _FUNC_HDR.finditer(csf.text, 0, off):
                        pass
                    am = None
                    for am in re.finditer(r"\b" + re.escape(a) + r"\s*(?:,\s*\w+\s*)*:?=(?!=)\s*", csf.text[:off]):
                        pass
                    if am and (fh is None or am.start() > fh.start()):
                        off = am.end()
                        a = csf.text[off:_stmt_end(self.masked(csf), off)].strip()
                if a.startswith("map["):
                    bo = csf.text.find("{", off)
                    bc = _match_close(csf.text, bo) if bo >= 0 else None
                    spans.append((path, off, bc or off))
                    continue
                cm = re.match(r"((?:\w+\.)*\w+)\s*\(", a)
                hit = self.callee(csf, cm.group(1), off) if cm else None
                if hit:
                    hsf, hm = hit
                    spans.append((hsf.path, hm.start(), _match_close(hsf.text, hm.end() - 1) or hm.end()))
            own = [k for k in keys if any(k[0] == p and lo <= k[4] <= hi for p, lo, hi in spans)]
            if own:
                return own
        return None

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
    _tasks(facts, repo)
    _sdk_calls(facts, repo)


# SDK functions that only build a value: pointer helpers named after a Go basic type (go-github's github.String,
# aws.Bool) and functional options (slack.MsgOptionText, option.WithAPIKey, sentry.WithX)
_SDK_VALUE_HELPER = re.compile(r"(?:String|Bool|Byte|Rune|Int|Int8|Int16|Int32|Int64|Uint|Uint8|Uint16|Uint32|Uint64|Float32|Float64"
                               r"|Ptr|Stringify|Time|Timestamp)|\w*Options?|\w*Option[A-Z]\w*|With[A-Z]\w*")


def _sdk_calls(facts, repo):
    """Call sites of SDK clients: every call on the imported package (rollbar.Error(..), github.NewClient(..)) is
    where the program talks to that service, so the functions that reach it are known. An OAuth2 config whose
    Endpoint comes from golang.org/x/oauth2/<provider> talks to that provider where the package exchanges a code
    or builds a token client (Config.Exchange / .Client / .TokenSource / .PasswordCredentialsToken)."""
    for sf in sorted(repo.files, key=lambda f: f.path):
        mt = repo.masked(sf)
        for local, path in sorted(sf.bindings.items()):
            sdk = next((v for imp, v in SDK_IMPORTS if path == imp or path.startswith(imp + "/")), None)
            if sdk is None or any(path == imp or path.startswith(imp + "/") for imp in PROCESS_SDKS) or sf.go_imports.get(local) is not None:
                continue
            seen = set()
            for m in re.finditer(r"(?<![\w.])" + re.escape(local) + r"\.([A-Z]\w*)\s*\(", mt):
                if _SDK_VALUE_HELPER.fullmatch(m.group(1)):
                    continue                      # builds a value or an option locally; nothing is sent
                ln = sf.line_of_offset(m.start())
                if ln not in seen:
                    seen.add(ln)
                    facts.add("outbound_call", DET, _ev(sf, ln), file=sf.path, protocol="https", operation="call", sdk_service=sdk[0], host=sdk[1], entity_kind=sdk[2], package=path)
    for d, text in sorted(repo.pkg_text.items()):
        provs = set()
        for sf in repo.files:
            if os.path.dirname(sf.path) != d:
                continue
            for local, path in sf.bindings.items():
                pm = re.fullmatch(r"golang\.org/x/oauth2/(\w+)", path)
                if pm and pm.group(1) in OAUTH2_PROVIDERS and re.search(r"(?<![\w.])" + re.escape(local) + r"\.Endpoint\b", repo.masked(sf)):
                    provs.add(pm.group(1))
        if len(provs) != 1:
            continue                              # one provider configured in the package: its calls go there
        name, host = OAUTH2_PROVIDERS[provs.pop()]
        for sf in repo.files:
            if os.path.dirname(sf.path) != d:
                continue
            for m in re.finditer(r"\.(Exchange|PasswordCredentialsToken|DeviceAuth|DeviceAccessToken)\s*\(", repo.masked(sf)):
                facts.add("outbound_call", DET, _ev(sf, sf.line_of_offset(m.start())), file=sf.path, protocol="https", operation="oauth", sdk_service=f"{name} identity provider",
                          host=host, entity_kind="system", package="golang.org/x/oauth2")


_TIMER_CHAN = re.compile(r"\btime\.(?:After|Tick)\s*\(|\.C\b")
_EXIT = re.compile(r"\b(?:return|break|goto)\b|\bos\.Exit\(|\bpanic\(|\blog\.Fatal")


def _flat(block):
    """The block's own statements: nested {..} bodies removed."""
    prev = None
    while prev != block:
        prev, block = block, re.sub(r"\{[^{}]*\}", "", block)
    return block


def _periodic_loop(body):
    """True when a function body (masked text) repeats work on a timer for as long as it runs: an unbounded loop
    (`for {`, `for range ticker.C`, `for cond {` without a counter) that ranges over a ticker channel
    (time.Tick, t.C), sleeps or waits on a timer channel as one of its own statements, or selects a timer case
    (time.After, t.C) that goes on looping. A bounded retry loop, a sleep only on an error branch and a timer case
    that ends the loop (a timeout) are not periodic."""
    for m in re.finditer(r"\bfor\b([^{};]*(?:;[^{}]*)?)\{", body):
        hdr = m.group(1).strip()
        if ";" in hdr or re.search(r"[^<-]<[^-]|>", hdr) and "range" not in hdr:
            continue                                        # a counted or bounded loop
        close = _match_close(body, m.end() - 1)
        if close is None:
            continue
        lb = body[m.end():close]
        if "range" in hdr and _TIMER_CHAN.search(hdr.split("range", 1)[1]):
            return True
        own = _flat(lb)
        if re.search(r"\btime\.Sleep\s*\(|<-\s*(?:time\.(?:After|Tick)\s*\(|[\w.]+\.C\b)", own):
            return True
        for sm in re.finditer(r"\bselect\s*\{", lb):
            sc = _match_close(lb, sm.end() - 1)
            if sc is None:
                continue
            cases = re.split(r"(?m)^\s*(?:case\b|default\s*:)", lb[sm.end():sc])
            for c in cases:
                hc = re.split(r":(?!=)", c, maxsplit=1)
                head, cbody = hc[0], hc[1] if len(hc) > 1 else ""
                if _TIMER_CHAN.search(head) and "<-" in head and not _EXIT.search(cbody):
                    return True
    return False


def _tasks(facts, repo):
    """Background work: a goroutine started with `go f()` / `go x.f()` / `go func(){..}()` whose body loops on a
    timer is a scheduled task (TASK <function>) that runs for the life of the process, from the function that
    starts it; so is a func registered with robfig/cron (c.AddFunc(spec, f))."""
    done = set()
    for sf in sorted(repo.files, key=lambda f: f.path):
        mt = repo.masked(sf)
        if "go " not in mt and "AddFunc" not in mt:
            continue
        cron = bool(re.search(r'"github\.com/robfig/cron(?:/v\d+)?"', sf.text))
        for m in re.finditer(r"(?m)^\s*go\s+(func\s*\(|[\w.]+\s*\()|\b\w+\.AddFunc\s*\(", mt):
            if m.group(0).lstrip().startswith("go"):
                if m.group(1).startswith("func"):
                    tgt, i = None, m.start(1)
                else:
                    tgt, i = re.sub(r"\s+", "", m.group(1)).rstrip("("), None
            else:
                if not cron:
                    continue
                args, _close = _call_args(mt, m.end() - 1)
                if not args or len(args) < 2:
                    continue
                a1 = args[1][1]
                tgt, i = (None, args[1][0]) if a1.startswith("func") else (a1, None)
            encl = None
            for fh in _FUNC_HDR.finditer(sf.text, 0, m.start()):
                encl = fh
            if encl is None or (encl.group(3) not in ("main", "init") and not repo.referenced(encl.group(3))):
                continue                         # started from a function nothing calls: never runs
            if tgt is None:                       # a func literal: its own body
                bo = mt.find("{", i)
                bc = _match_close(mt, bo) if bo >= 0 else None
                if bc is None or not (cron or _periodic_loop(mt[bo:bc])):
                    continue
                hsf, span, name = sf, (sf.line_of_offset(i), sf.line_of_offset(bc)), encl.group(3)
            else:
                hit = repo.callee(sf, tgt, m.start())
                if hit is None:
                    continue
                hsf, hm = hit
                hmt = repo.masked(hsf)
                bc = _match_close(hmt, hm.end() - 1)
                if bc is None or not (cron or _periodic_loop(hmt[hm.end():bc])):
                    continue
                span, name = (hsf.line_of_offset(hm.start()), hsf.line_of_offset(bc)), hm.group(3)
            if (hsf.path, span) in done:
                continue
            done.add((hsf.path, span))
            facts.add("entry_point", DET, _ev(hsf, span[0], span[1]), file=hsf.path, protocol="in_process", method="TASK", path=name,
                      router="<tasks>", route_controls=[], handler_span=span)


def _consumers(idx, facts, repo):
    """One CONSUME entry point per consumed queue, exchange or subject (path '<technology>/<name>'), whose name is
    traced through constructors and config to its value. When the name reached the consumer through a package that
    dispatches each message by a key in a map[string]<handler func> (s.router[d.Type]), every literal key code
    puts in that map is its own entry point ('<technology>/<name> <key>') served by the handler stored under it."""
    done = set()
    for c in repo.consumers:
        sf = c["sf"]
        traced = repo.trace_value(sf, c["expr"], c["offset"])
        if not traced:
            # no caller supplies the name: drop the consumer only when its function is used nowhere (never started);
            # a call the tracing cannot follow (an interface, a function value) still starts it: '{param}'
            fh = None
            for fh in _FUNC_HDR.finditer(sf.text, 0, c["offset"]):
                pass
            if fh is not None and repo.referenced(fh.group(3)):
                traced = [(None, None, (os.path.dirname(sf.path),), ())]
        for value, env, dirs, sites in traced:
            dest = value or "{" + (env or re.sub(r"\s+", "", c["expr"])[:40]) + "}"
            table = repo.dispatch_table(dirs)
            if (c["tech"], dest, sf.path, c["line"], table) in done:
                continue
            done.add((c["tech"], dest, sf.path, c["line"], table))
            facts.add("store_access", DET, _ev(sf, c["line"], c["end"]), file=sf.path, technology=c["tech"], operation="read", logical_name=dest, method="consume")
            keys = repo.dispatch_keys(*table) if table else []
            keys = repo.keys_at_sites(keys, sites) or keys
            for kf, kl, key, h, _ko in keys:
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
                    ctl.append(facts.add("control", DET, _ev(ksf, kl), file=kf, control_kind="authn", name=chk[0][:60], scope="route", **(dict(conditional=True) if chk[1] else {})))
                facts.add("entry_point", DET, _ev(ksf, kl), file=kf, protocol=c["proto"], method="CONSUME", path=f"{c['tech']}/{dest} {key}", router="<consumers>", route_controls=ctl, **attrs)
            if not keys:
                facts.add("entry_point", DET, _ev(sf, c["line"], c["end"]), file=sf.path, protocol=c["proto"], method="CONSUME", path=f"{c['tech']}/{dest}", router="<consumers>", route_controls=[], **c["handler"])


def _grpc_option_spans(repo, sf, expr, off, cond, out, depth=0, seen=None):
    """Where the server options passed as `expr` (at `off` in sf) are built, following []grpc.ServerOption{..}
    literals, append(..), local variables (every assignment before the use), parameters (through the callers) and
    project functions (their return expressions). Appends (path, start, end, conditional) spans: an interceptor call
    inside one reaches the server, conditionally when an if/for/switch of the building function stands around it.
    -> False when part of the value cannot be followed (a library call, a field, a parameter nobody passes)."""
    seen = set() if seen is None else seen
    e = expr.strip()
    out.append((sf.path, off, off + len(e), cond))
    if e.endswith("..."):
        e = e[:-3].rstrip()
    if depth > 5 or (sf.path, off) in seen:
        return depth <= 5
    seen.add((sf.path, off))
    mt = repo.masked(sf)
    gal = [a for a, p in sf.bindings.items() if p == "google.golang.org/grpc"]
    lm = re.match(r"append\s*\(|\[\]\s*\*?[\w.]+\s*\{", e)
    if lm:
        args, _c = _call_args(sf.text, off + lm.end() - 1)
        ok = True
        for a_off, a in args or []:
            ok = _grpc_option_spans(repo, sf, a, a_off, cond, out, depth + 1, seen) and ok
        return ok
    cm = re.match(r"((?:\w+\.)*\w+)\s*\(", e)
    if cm:
        if cm.group(1).split(".")[0] in gal:
            return True                        # grpc.Creds(..), grpc.UnaryInterceptor(..): an option itself
        hit = repo.callee(sf, cm.group(1), off)
        if not hit:
            return False                       # a library helper: what it adds is not known
        hsf, hm = hit
        hmt = repo.masked(hsf)
        close = _match_close(hsf.text, hm.end() - 1) or hm.end()
        ok = True
        for rm in re.finditer(r"\breturn\b[ \t]*", hmt[hm.end():close]):
            ro = hm.end() + rm.end()
            rexpr = hsf.text[ro:_stmt_end(hmt, ro)]
            if not rexpr.strip():
                continue
            rcond = cond or _block_depth(hmt, hm.end(), ro, _CTRL_KW) > 0
            first = _split_top(rexpr, ro)
            if first:
                ok = _grpc_option_spans(repo, hsf, first[0][1], first[0][0], rcond, out, depth + 1, seen) and ok
        return ok
    fm = re.fullmatch(r"((?:[A-Za-z_]\w*\.)+)([A-Za-z_]\w*)", e)
    if fm:                                     # s.serverOpts: every value code stores in that field of that type
        chain = fm.group(1).rstrip(".").split(".")
        rt = repo.chain_type(sf, chain, off)
        if rt is None:
            return False
        field, ok, found = fm.group(2), True, False
        for psf in sorted(repo.files, key=lambda f: f.path):
            if field not in psf.text:
                continue
            pmt = repo.masked(psf)
            for am in re.finditer(r"(?<![\w.])((?:\w+\.)*\w+)\." + re.escape(field) + r"\s*=(?!=)[ \t]*", pmt):
                bt = repo.chain_type(psf, am.group(1).split("."), am.start())
                if bt != rt and not (bt is None and repo.field_owners(rt[0], field) == {rt[1]}
                                     and (os.path.dirname(psf.path) == rt[0] or rt[0] in psf.go_imports.values())):
                    continue                   # another type's field (a receiver whose type is not known: the one owner)
                found = True
                pfh = None
                for pfh in _FUNC_HDR.finditer(psf.text, 0, am.start()):
                    pass
                acond = cond or (pfh is not None and _block_depth(pmt, pfh.end(), am.start(), _CTRL_KW) > 0)
                first = _split_top(psf.text[am.end():_stmt_end(pmt, am.end())], am.end())
                if first:
                    ok = _grpc_option_spans(repo, psf, first[0][1], first[0][0], acond, out, depth + 1, seen) and ok
            for km in re.finditer(r"[{,]\s*" + re.escape(field) + r"\s*:\s*", pmt):
                lb = pmt.rfind("{", 0, km.start() + 1)
                tm = re.search(r"(?:(\w+)\.)?(\w+)\s*$", pmt[:lb])
                tdir = (psf.go_imports.get(tm.group(1)) if tm and tm.group(1) else os.path.dirname(psf.path))
                if not tm or (tdir, tm.group(2)) != rt:
                    continue
                found = True
                first = _split_top(psf.text[km.end():_stmt_end(pmt, km.end())], km.end())
                if first:
                    ok = _grpc_option_spans(repo, psf, first[0][1], first[0][0], cond, out, depth + 1, seen) and ok
        return ok and found
    if not re.fullmatch(r"[A-Za-z_]\w*", e):
        return False
    fh = None
    for fh in _FUNC_HDR.finditer(sf.text, 0, off):
        pass
    if fh is None:
        return False
    plist = [p for _o, p in _split_top(fh.group(4)) if p.split()]
    params = [p.split()[0] for p in plist]
    if e in params:                            # a parameter: what the callers pass (all the rest for a variadic one)
        pos = params.index(e)
        variadic = "..." in plist[pos] or (pos == len(plist) - 1 and "..." in fh.group(4))
        sites = repo.call_sites(os.path.dirname(sf.path), fh.group(2), fh.group(3))
        ok = bool(sites)
        for csf, open_idx in sites:
            cargs, _c = _call_args(csf.text, open_idx)
            if cargs is None or (len(cargs) <= pos and not variadic):
                ok = False
                continue
            for a_off, a in (cargs[pos:] if variadic else [cargs[pos]]):
                ok = _grpc_option_spans(repo, csf, a, a_off, cond, out, depth + 1, seen) and ok
        return ok
    found, ok = False, True
    for am in re.finditer(r"(?:\bvar\s+)?(?<![\w.])" + re.escape(e) + r"\b(?:\s*,\s*\w+)*\s*(?::=|=(?!=)|\s+\[\][\w.*]+\s*(?:=|$|;|\n))", mt[fh.end():off]):
        found = True
        ro = fh.end() + am.end()
        if not mt[ro - 1] == "=":
            continue                           # var opts []grpc.ServerOption: empty
        while ro < off and sf.text[ro] in " \t":
            ro += 1
        rexpr = sf.text[ro:_stmt_end(mt, ro)]
        first = _split_top(rexpr, ro)
        if first:
            acond = cond or _block_depth(mt, fh.end(), fh.end() + am.start(), _CTRL_KW) > 0
            ok = _grpc_assigned_spans(repo, sf, e, first[0][1], first[0][0], cond, acond, out, depth, seen) and ok
    if not found:                              # a package-level var serverOpts = []grpc.ServerOption{..}
        return _grpc_pkg_var_spans(repo, sf, e, cond, out, depth, seen)
    return ok and found


def _grpc_assigned_spans(repo, sf, var, rexpr, ro, cond, acond, out, depth, seen):
    """One assignment var = rexpr of server options, made under acond. In var = append(var, x..) the earlier value of
    var keeps the condition of the code around (a TLS option appended under an if does not make the interceptors
    already in var conditional); only what this append adds takes acond."""
    am = re.match(r"append\s*\(", rexpr)
    if am:
        args, _c = _call_args(sf.text, ro + am.end() - 1)
        if args and args[0][1].strip() == var:
            out.append((sf.path, ro, ro + len(rexpr), acond))
            ok = True
            for i, (a_off, a) in enumerate(args):
                ok = _grpc_option_spans(repo, sf, a, a_off, cond if i == 0 else acond, out, depth + 1, seen) and ok
            return ok
    return _grpc_option_spans(repo, sf, rexpr, ro, acond, out, depth + 1, seen)


def _grpc_pkg_var_spans(repo, sf, var, cond, out, depth, seen):
    """Server options held in a package-level variable: its initialiser (var x = .. or inside a var ( .. ) block),
    and every assignment to it in a function of the package that does not declare its own x. An assignment in init()
    holds unconditionally (unless an if/for/switch encloses it); one in any other function only when that function
    runs, so it is conditional. -> False when no initialiser or assignment is found."""
    d = os.path.dirname(sf.path)
    found, ok = False, True
    for psf in sorted((f for f in repo.files if os.path.dirname(f.path) == d), key=lambda f: f.path):
        if var not in psf.text:
            continue
        pmt = repo.masked(psf)
        bodies, hdrs = [], list(_FUNC_HDR.finditer(psf.text))
        for i, fh in enumerate(hdrs):         # a body ends at its brace, at the latest where the next func starts
            nxt = hdrs[i + 1].start() if i + 1 < len(hdrs) else len(pmt)
            bodies.append((fh, fh.end(), min(_match_close(pmt, fh.end() - 1) or nxt, nxt)))
        for vm in re.finditer(r"^(?:var[ \t]+|[ \t]+)" + re.escape(var) + r"\b[^=\n:{]*=(?!=)[ \t]*", pmt, re.M):
            if any(lo <= vm.start() < hi for _f, lo, hi in bodies):
                continue
            if not vm.group(0).startswith("var") and not re.search(r"\bvar\s*\([^()]*$", pmt[:vm.start()]):
                continue
            found = True
            first = _split_top(psf.text[vm.end():_stmt_end(pmt, vm.end())], vm.end())
            if first:
                ok = _grpc_option_spans(repo, psf, first[0][1], first[0][0], cond, out, depth + 1, seen) and ok
        for fh, lo, hi in bodies:
            ftext = pmt[lo:hi]
            if not re.search(r"(?<![\w.])" + re.escape(var) + r"\s*=(?!=)", ftext):
                continue
            params = [p.split()[0] for _o, p in _split_top(fh.group(4)) if p.split()]
            if var in params or re.search(r"(?<![\w.])" + re.escape(var) + r"\b(?:\s*,\s*\w+)*\s*:=|\bvar\s+" + re.escape(var) + r"\b", ftext):
                continue                       # a local of the same name
            for am in re.finditer(r"(?<![\w.])" + re.escape(var) + r"\s*=(?!=)[ \t]*", ftext):
                found = True
                ro = lo + am.end()
                first = _split_top(psf.text[ro:_stmt_end(pmt, ro)], ro)
                if first:
                    acond = cond or fh.group(3) != "init" or fh.group(2) is not None or _block_depth(pmt, lo, lo + am.start(), _CTRL_KW) > 0
                    ok = _grpc_assigned_spans(repo, psf, var, first[0][1], first[0][0], cond, acond, out, depth, seen) and ok
    return ok and found


def _service_rpc_kinds(repo, e):
    """{"unary", "stream"}: the kinds of RPC a gRPC service has, from its generated ServiceDesc (Methods / Streams),
    else from the exported methods of its implementation type; None when neither is in the analyzed code."""
    name = e["path"]
    for d, text in repo.const_text.items():
        m = re.search(r"\b" + re.escape(name) + r"_ServiceDesc\s*=\s*grpc\.ServiceDesc\s*\{", text)
        if m:
            close = _match_close(text, m.end() - 1) or len(text)
            body = text[m.end():close]
            kinds = set()
            if re.search(r"\bMethodName\s*:", body):
                kinds.add("unary")
            if re.search(r"\bStreamName\s*:", body):
                kinds.add("stream")
            return kinds or None
    for d, text in repo.const_text.items():    # the generated <Svc>Server interface lists the RPCs with their shapes
        m = re.search(r"^type\s+" + re.escape(name) + r"Server\s+interface\s*\{", text, re.M)
        if m:
            close = _match_close(text, m.end() - 1) or len(text)
            kinds = set()
            for mm in re.finditer(r"^\s*([A-Z]\w*)\(([^)\n]*)\)\s*([^\n]*)", text[m.end():close], re.M):
                if re.search(r"\bgrpc\.(?:ServerStream|\w*StreamingServer)\b|\b\w+_\w+Server\b", mm.group(2)):
                    kinds.add("stream")
                elif "context.Context" in mm.group(2):
                    kinds.add("unary")
            if kinds:
                return kinds
    tf, cls = e.get("handler_file"), e.get("handler_class")
    sf = repo.by_path.get(tf) if tf else None
    kinds = set()
    if sf is not None:
        for m in _FUNC_HDR.finditer(repo.pkg_text.get(os.path.dirname(sf.path), "")):
            if m.group(2) != cls or not m.group(3)[:1].isupper():
                continue
            if re.search(r"\bgrpc\.(?:ServerStream|\w*StreamingServer)\b|\b\w+_\w+Server\b", m.group(4)):
                kinds.add("stream")
            elif re.search(r"\bcontext\.Context\b", m.group(4)) and "error" in m.group(5):
                kinds.add("unary")
    return kinds or None


_FM_LOG_CALL = re.compile(r"(?:\b(?:log|slog|logger|logrus|zap|zerolog|klog|glog)\.\w+|\.(?:Print|Debug|Info|Warn|Warning|Error|Trace|Log|Str)\w*)\s*\($")


def _fm_table_keys(repo, sf, name):
    """The keys of a map `name` that an interceptor indexes with info.FullMethod, when the map is built from a
    composite literal (in the function or at package level of sf) and no code of the package writes to it
    (name[k] = v, delete(name, ..)). -> [offset in sf.text of each key] or None when the keys are not all known."""
    mt = repo.masked(sf)
    defs = list(re.finditer(r"(?<![\w.])" + re.escape(name) + r"\s*(?::=|=(?!=)|\s+=)\s*map\[[^\]\n]*\][^{\n]*\{", mt))
    if len(defs) != 1:
        return None
    d = os.path.dirname(sf.path)
    for psf in repo.files:
        if os.path.dirname(psf.path) == d and name in psf.text and re.search(
                r"(?<![\w.])" + re.escape(name) + r"\s*\[[^\]\n]*\]\s*(?:=(?!=)|:=)|\bdelete\(\s*" + re.escape(name) + r"\b|(?<![\w.])" + re.escape(name) + r"\s*=(?!=)(?!\s*map\[)", repo.masked(psf)):
            return None
    open_ = defs[0].end() - 1
    close = _match_close(sf.text, open_)
    if close is None:
        return None
    out = []
    for off, ent in _split_top(sf.text[open_ + 1:close], open_ + 1):
        if not ent.strip():
            continue
        km = re.match(r"\s*(\"[^\"\n]*\"|`[^`]*`|[A-Za-z_][\w.]*)\s*:", ent)
        if not km:
            return None
        out.append(off + km.start(1))
    return out


def _full_method_skips(repo, fsf, fm):
    """The services an interceptor lets through by comparing info.FullMethod (==, !=, switch cases) with a literal
    "/pkg.Service/Method" or a constant holding one (pb.<Svc>_<Method>_FullMethodName, a package const), or by a
    prefix test strings.HasPrefix(info.FullMethod, "/pkg.Service/").
    -> (services, unresolved): unresolved is True when any use of FullMethod other than these and logging is found
    (a table lookup, a helper call, a copy into a variable), or a compared value cannot be resolved: then which
    methods skip the check is not known, whatever else the body names."""
    close = _match_close(fsf.text, fm.end() - 1) or fm.end()
    body, mbody = fsf.text[fm.end():close], repo.masked(fsf)[fm.end():close]
    if "FullMethod" not in mbody:
        return set(), False
    skipped = {x.split(".")[-1] for x in re.findall(r"\"/([\w.]+)/\w*\"", body)}
    operands, unresolved, prefixes = [], False, []
    for um in re.finditer(r"\b\w+\.FullMethod\b", mbody):
        before, after = mbody[:um.start()], mbody[um.end():]
        am = re.match(r"\s*(?:==|!=)\s*", after)
        if am:
            operands.append(fm.end() + um.end() + am.end())
            continue
        bm = re.search(r"([\w.]+|\"[^\"]*\")\s*(?:==|!=)\s*$", before)
        if bm:
            operands.append(fm.end() + bm.start(1))
            continue
        sm = re.search(r"\bswitch\s+$", before)
        if sm and re.match(r"\s*\{", after):
            sc = _match_close(mbody, um.end() + after.index("{")) or len(mbody)
            so = um.end() + after.index("{") + 1
            for cm in re.finditer(r"\bcase\b([^:]*):", mbody[so:sc]):
                for a_off, _a in _split_top(body[so + cm.start(1):so + cm.end(1)], fm.end() + so + cm.start(1)):
                    operands.append(a_off)
            continue
        tm = re.search(r"(?<![\w.])([A-Za-z_]\w*)\s*\[\s*$", before)
        if tm and re.match(r"\s*\]", after):
            keys = _fm_table_keys(repo, fsf, tm.group(1))
            if keys is not None:               # a map built from literal keys that nothing adds to
                operands.extend(keys)
                continue
        pm = re.search(r"\b(\w+)\.(HasPrefix|Contains)\(\s*$", before)
        if pm and fsf.bindings.get(pm.group(1)) == "strings":
            args, _c = _call_args(fsf.text, fm.end() + pm.end() - 1)
            if args and len(args) == 2:
                prefixes.append(args[1][0])
                continue
        depth, i = 0, len(before) - 1
        while i >= 0:                          # the call this use is an argument of
            ch = before[i]
            if ch in ")]}":
                depth += 1
            elif ch in "([{":
                if depth == 0:
                    break
                depth -= 1
            elif ch in ";\n" and depth == 0:
                i = -1
                break
            i -= 1
        if i >= 0 and before[i] == "(" and _FM_LOG_CALL.search(before[max(0, i - 60):i + 1]):
            continue                           # only logged
        unresolved = True                      # a table lookup, a helper call, a copy: not followed
    for o in operands:
        om = re.match(r"\"[^\"\n]*\"|`[^`]*`|[A-Za-z_][\w.]*", fsf.text[o:])
        vals = repo.trace_value(fsf, om.group(0), o) if om else []
        for v in vals or [(None,)]:
            vm = re.fullmatch(r"/([\w.]+)/\w*", v[0] or "")
            if vm:
                skipped.add(vm.group(1).split(".")[-1])
            else:
                unresolved = True
    for o in prefixes:
        om = re.match(r"\"[^\"\n]*\"|`[^`]*`|[A-Za-z_][\w.]*", fsf.text[o:])
        vals = repo.trace_value(fsf, om.group(0), o) if om else []
        for v in vals or [(None,)]:
            vm = re.fullmatch(r"/([\w.]*\w)/\w*", v[0] or "")
            if vm:
                skipped.add(vm.group(1).split(".")[-1])
            else:
                unresolved = True              # "/", "/api.", a computed prefix: may cover any service
    return skipped, unresolved


def _grpc_interceptors(facts, repo):
    """grpc.NewServer(grpc.UnaryInterceptor(auth), grpc.ChainUnaryInterceptor(a, b), grpc.StreamInterceptor(..)):
    the interceptors run before the methods of the services registered on the server, so with one gRPC server in
    the repository they are controls of its services. Only interceptor options that reach that NewServer call count
    (its arguments, or the options variable or helper function it is given; comments are not code); one added under
    an if/for/switch, or reaching it through a value that cannot be followed, is conditional. A unary interceptor
    guards unary RPCs and a stream interceptor streaming ones: a service with RPCs of a kind no interceptor of that
    control covers, or whose kinds are not known, is only partly guarded. An interceptor that lets methods through
    (info.FullMethod compared with "/pkg.Service/Method" or a constant holding one) guards those services only partly;
    when the compared value cannot be resolved, every service."""
    eps = [e for e in facts.by_kind("entry_point") if e["detector"] == DET and e["protocol"] == "grpc" and not e.get("infrastructure")]
    if not eps:
        return
    servers, found = [], []
    for sf in repo.files:
        aliases = [a for a, p in sf.bindings.items() if p == "google.golang.org/grpc"]
        if not aliases:
            continue
        al = "|".join(re.escape(a) for a in aliases)
        mt = repo.masked(sf)
        servers += [(sf, m.end() - 1) for m in re.finditer(r"\b(?:" + al + r")\.NewServer\(", mt)]
        for m in re.finditer(r"\b(?:" + al + r")\.(?:Chain)?(Unary|Stream)Interceptor\(", mt):
            ikind = m.group(1).lower()
            ioff = m.start()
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
                        found.append((sf, sf.line_of_offset(off), (k, f"{t[1]}.{nm.group(0).split('.')[-1]}", False), t[0], ikind, ioff))
                        continue
                if r:
                    found.append((sf, sf.line_of_offset(off), r, None, ikind, ioff))
    if len(servers) != 1:
        return
    ssf, sopen = servers[0]
    spans, followed = [], True
    for a_off, a in _call_args(ssf.text, sopen)[0] or []:
        followed = _grpc_option_spans(repo, ssf, a, a_off, False, spans) and followed
    controls = {}                              # (kind, name) -> {"cond": bool, "ikinds": set, "skipped", "all_cond", sf, line}
    for sf, line, (kind, name, cond), mdir, ikind, ioff in found:
        linked = [c for p, lo, hi, c in spans if p == sf.path and lo <= ioff < hi]
        if linked:
            cond = cond or any(linked)
        elif not followed:
            cond = True                        # the server's options come partly from code not followed: may reach it
        else:
            continue                           # built but never given to the server (dead code, another server)
        parts = name.split(".")
        d = mdir if mdir else (sf.go_imports.get(parts[0]) if len(parts) > 1 else os.path.dirname(sf.path))
        hit = repo.find_func(d, parts[-1], parts[0] if mdir else None) if d is not None else None
        skipped, all_cond = _full_method_skips(repo, *hit) if hit else (set(), False)
        cur = controls.setdefault((kind, name), dict(cond=True, ikinds={}, skipped=set(), all_cond=False, sf=sf, line=line))
        # one installation without a condition makes the control unconditional for that interceptor kind
        cur["ikinds"][ikind] = cur["ikinds"].get(ikind, True) and cond
        cur["cond"] = cur["cond"] and cond
        cur["skipped"] |= skipped
        cur["all_cond"] = cur["all_cond"] or all_cond
    # A service is guarded by a kind of control when the interceptors of that kind that run unconditionally for it
    # together cover every kind of RPC it has (a unary and a stream auth interceptor may be two functions).
    ids = {}
    for e in eps:
        rpc = _service_rpc_kinds(repo, e)
        svc = e["path"].split(".")[-1]
        full = {key: not c["all_cond"] and svc not in c["skipped"] for key, c in controls.items()}
        union = {}
        for (kind, name), c in controls.items():
            if full[(kind, name)]:
                union.setdefault(kind, set()).update(k for k, v in c["ikinds"].items() if not v)
        for (kind, name), c in controls.items():
            if rpc is not None and not (rpc & set(c["ikinds"])):
                continue                       # e.g. a stream interceptor on a service with only unary RPCs
            own = {k for k, v in c["ikinds"].items() if not v}
            cv = not (full[(kind, name)] and rpc is not None and rpc <= union.get(kind, set()) and rpc & own)
            if (kind, name, cv) not in ids:
                attrs = dict(conditional=True) if cv else {}
                ids[(kind, name, cv)] = facts.add("control", DET, _ev(c["sf"], c["line"]), file=c["sf"].path, control_kind=kind, name=name[:60], scope="route", **attrs)
            e.setdefault("route_controls", []).append(ids[(kind, name, cv)])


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
    # only a URL handed to an HTTP client call on this line: http.Redirect, a Location header or a log line sends nothing
    client_call = re.search(r"\bhttp\.NewRequest(?:WithContext)?\(", l) or any(_http_client(pkg_text, cm.group(1), client_cache)
                                                                           for cm in re.finditer(r"\b((?:\w+\.)*\w+)\.(?:Get|Post|Head|PostForm)\(", l))
    if m and client_call:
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
    if not p:                                  # unaliased github.com/zsais/go-gin-prometheus is named ginprometheus
        p = next((v for v in sf.bindings.values() if ident == "ginprometheus" and v.endswith("/go-gin-prometheus")), "")
    return p if re.search(r"(?:^|/)(?:fiberprometheus|ginprom|go-gin-prometheus)(?:/v\d+)?$|gofiber/contrib(?:/v\d+)?/(?:fiber)?prometheus(?:/v\d+)?$", p) else None


def _metrics_middleware_path(sf, arg):
    """app.Use(fiberprometheus.New(fiberprometheus.Config{MetricsPath: "/metrics"})) (gofiber/contrib): the route the
    middleware answers itself, "/metrics" by default. The older New(serviceName) form registers through RegisterAt."""
    m = re.match(r"\s*(\w+)\.New\(", arg)
    p = _prom_pkg(sf, m.group(1)) if m else None
    if not p or not re.search(r"gofiber/contrib/v\d+/prometheus", p):
        return None
    pm = re.search(r"\bMetricsPath\s*:\s*\"([^\"]+)\"", arg)
    return pm.group(1) if pm else "/metrics"


_BUILDER_METHOD_RX = re.compile(r"\.\s*(?:From|Insert|Update|Delete|Replace|Into|\w*Join)\(")
_TOKEN_CHECK_RX = re.compile(r"\b(?:jwt\.Parse(?:WithClaims)?|\w*\.?Parse(?:Token|JWT|AccessToken)|Verify(?:Token|JWT|IDToken|AccessToken)|ValidateToken)\(")


def _in_handler_authn(repo, sf, line, expr):
    """A message handler that verifies a token from the message and returns on failure (extractUserID(d, ..) that
    calls jwt ParseToken, then `if err != nil { return }`): (name of that check, conditional), or None. A check
    that sits inside an if/switch/for of the handler (`if _, ok := d.Headers["token"]; ok { .. }`) does not run
    for every message: conditional."""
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

    mbody = _masked(body)
    found = None
    for cm in re.finditer(r"\berr\s*:?=\s*(?:[\w.]+\.)?(\w+)\(|,\s*err\s*:?=\s*(?:[\w.]+\.)?(\w+)\(", mbody):
        callee = cm.group(1) or cm.group(2)
        if not returns_on_error(body[cm.end():]):
            continue
        cond = _block_depth(mbody, 0, cm.start(), _CTRL_KW) > 0
        if found and (cond or not found[1]):
            continue
        if _TOKEN_CHECK_RX.search(body[cm.start():cm.end()]):
            found = (callee, cond)
            continue
        fm = re.search(r"^func\s+(?:\([^)]*\)\s*)?" + re.escape(callee) + r"\([^)]*\)[^{\n]*\{", pkg, re.M)
        bc = _match_close(pkg, fm.end() - 1) if fm else None
        cbody = pkg[fm.end():bc] if fm and bc else ""
        tm = _TOKEN_CHECK_RX.search(cbody)
        if tm and returns_on_error(cbody[tm.start():]):
            found = (callee, cond)
    return found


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
            passthrough = bool(r and r[0] == "authn" and not r[2] and re.fullmatch(r"[A-Za-z_][\w.]*", a.strip()) and _mw_passes_through(repo, sf, a.strip(), starts[line - 1]))
            if passthrough:
                r = (r[0], r[1], True)           # identity loading that never rejects a request without credentials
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
                if passthrough:
                    attrs["passthrough"] = True      # not a guard, but its code runs for every route it wraps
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
        # a comment line never continues into the next statement (`// Remove row from database.`); a raw string
        # literal left open (`db.Query(ctx, \``) runs on until its closing backtick
        # a grouped declaration (`var (`, `const (`, `import (`, `type (`) opens a block, not a continued statement;
        # comment lines inside a continued statement are skipped, not glued in (a `//` mid-statement would hide the rest)
        while i + 1 < len(lines) and not t.lstrip().startswith("//") and len(t) < 2000 \
                and not re.match(r"\s*(?:var|const|import|type)\s*\($", _no_comments(t).rstrip()):
            code = _no_comments(t).rstrip()
            if not (_open_raw(t) or lines[i + 1].lstrip().startswith(".") or code.endswith((".", ",", "("))):
                break
            if not _open_raw(t) and lines[i + 1].lstrip().startswith("//"):
                i += 1
                continue
            raw = _open_raw(t)
            head = t if raw else code                # a trailing `// comment` would swallow every line joined after it
            i += 1; t = (head if code.endswith(".") and not raw else head + " ") + lines[i].strip()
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
        if re.search(r"\bautocert\.NewListener\(", l):       # autocert.NewListener serves TLS on :443
            facts.add("listener", DET, _ev(sf, i), file=sf.path, port="443", tls=True)
        m = re.search(r"net\.Listen\(\"tcp\",\s*([^)]+)\)", l)
        if m:
            facts.add("listener", DET, _ev(sf, i), file=sf.path, port=m.group(1).strip()[:40], tls=False)
        # ---- gRPC
        m = re.search(r"\b\w+\.Register(\w+)Server\(", l)
        args = _call_args(text, lo + m.end() - 1)[0] if m else None
        if m and m.group(1).endswith("Handler") and args and (len(args) == 3 or re.match(r"(?:ctx|context\.|\w+\.Context\(\))", args[0][1])):
            m = None        # grpc-gateway's Register<X>HandlerServer(ctx, mux, srv): the HTTP gateway of service X, not a service
        if m:
            # protoc-gen-go-grpc names the function Register<proto service name>Server: the name is used as is
            attrs = {}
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
            for m in re.finditer(r"\b([\w.]+)\.Consume(WithContext)?\(", l):
                args, close = _call_args(text, lo + m.end() - 1)
                if m.group(2) and args:
                    args = args[1:]               # amqp091-go >= 1.9: ConsumeWithContext(ctx, queue, ..)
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
                # the callback by position: Subscribe(subj, cb, opts ...SubOpt), QueueSubscribe(subj, queue, cb, opts...)
                # (JetStream passes nats.Durable(..), nats.ManualAck() after it)
                hpos = {"Subscribe": 1, "QueueSubscribe": 2}.get(m.group(2))
                harg = args[hpos] if hpos is not None and len(args) > hpos else None
                h = harg[1] if harg else ""
                if h.startswith("func"):
                    bo = text.find("{", harg[0])
                    bc = _match_close(text, bo) if bo >= 0 else None
                    hattrs = dict(handler_span=(sf.line_of_offset(harg[0]), sf.line_of_offset(bc) if bc is not None else i))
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
            # the JetStream API (nats.go/jetstream): cons, _ := js.CreateOrUpdateConsumer(ctx, "STREAM",
            # jetstream.ConsumerConfig{FilterSubject: ".."}); cons.Consume(handler) / cons.Messages() / cons.Fetch(n)
            for m in re.finditer(r"\b(\w+)\.(Consume|Messages|Fetch|FetchNoWait|FetchBytes|Next)\(", l):
                sc = scope_of(i)
                seg_lo = starts[sc[0] - 1] if sc else 0
                cm = None
                for cm in re.finditer(r"\b" + re.escape(m.group(1)) + r"\s*(?:,\s*\w+\s*)?:?=\s*([\w.]+)\.(?:CreateOrUpdateConsumer|CreateConsumer|UpdateConsumer|Consumer|OrderedConsumer)\(", text[seg_lo:lo + m.start()]):
                    pass
                # the consumer is made on the JetStream context (js.CreateOrUpdateConsumer(ctx, "STREAM", cfg)) or on
                # a stream value (s, _ := js.CreateStream(ctx, StreamConfig{Name: ..}) / js.Stream(ctx, "STREAM");
                # s.CreateOrUpdateConsumer(ctx, cfg))
                if not cm or not repo.lib_receiver(d, cm.group(1), NATS_LIBS, ("New", "NewWithDomain", "NewWithAPIPrefix"), _JS_DERIVED):
                    continue
                cargs, _cc = _call_args(text, seg_lo + cm.end() - 1)
                cargs = cargs or []
                sm = None
                for sm in re.finditer(r"\b" + re.escape(cm.group(1).split(".")[-1]) + r"\s*(?:,\s*\w+\s*)?:?=\s*[\w.]+\.(?:CreateStream|CreateOrUpdateStream|UpdateStream|Stream)\(", text[:seg_lo + cm.start()]):
                    pass
                on_stream = sm is not None or not (len(cargs) > 1 and re.match(r"\s*(?:\"|`|[A-Za-z_][\w.]*\s*$)", cargs[1][1]))
                expr = off = None
                for ca_off, ca in cargs[1:]:
                    fm = re.search(r"\bFilterSubjects?\s*:\s*(?:\[\]string\s*\{\s*)?(\"[^\"\n]*\"|`[^`]*`|[A-Za-z_][\w.]*)", ca)
                    if fm:
                        expr, off = fm.group(1), ca_off + fm.start(1)
                        break
                if expr is None and not on_stream and len(cargs) > 1:   # no subject filter: the whole stream
                    off, expr = cargs[1]
                if expr is None and sm is not None:   # the stream's name, from where the stream value comes from
                    sargs, _sc = _call_args(text, sm.end() - 1)
                    for sa_off, sa in (sargs or [])[1:2]:
                        nm = re.search(r"\bName\s*:\s*(\"[^\"\n]*\"|`[^`]*`|[A-Za-z_][\w.]*)", sa)
                        if nm:
                            expr, off = nm.group(1), sa_off + nm.start(1)
                        elif re.fullmatch(r"\s*(?:\"[^\"\n]*\"|`[^`]*`|[A-Za-z_][\w.]*)\s*", sa):
                            expr, off = sa.strip(), sa_off
                if expr is None:                  # a stream passed in: its name is not known here
                    expr, off = cm.group(1), seg_lo + cm.start(1)
                args, close = _call_args(text, lo + m.end() - 1)
                h = args[0] if m.group(2) == "Consume" and args else None
                if h and h[1].startswith("func"):
                    bo = text.find("{", h[0])
                    bc = _match_close(text, bo) if bo >= 0 else None
                    hattrs = dict(handler_span=(sf.line_of_offset(h[0]), sf.line_of_offset(bc) if bc is not None else i))
                elif h and re.fullmatch(r"[A-Za-z_][\w.]*", h[1]):
                    hattrs = dict(handler_ref=h[1])
                else:                             # Messages()/Fetch(): the enclosing function handles what it pulls
                    hattrs = dict(handler_span=(sc[0], sc[1])) if sc else {}
                repo.consumers.append(dict(sf=sf, line=i, end=end_line(close), tech="nats", proto="pubsub", expr=expr, offset=off, handler=hattrs))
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
        fm = None if m else re.search(r"^\s*(\w+)\s*:\s*" + CTORS, l)      # a struct field built in a literal: Server{router: mux.NewRouter()}
        if fm:
            add_router(fm.group(1), i, True, fm.group(2).split(".")[0])
            facts.add("app", DET, _ev(sf, i), file=sf.path, framework=fm.group(2).split(".")[0])
        elif m:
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
        # gorilla Route builder: r.PathPrefix("/api").Handler(sub) mounts a router; r.PathPrefix(p).Handler(h),
        # r.Path(p).Methods(..).HandlerFunc(f), r.Methods(..).Path(p).Handler(h) (also split over lines) is a route.
        # PathPrefix matches every path under the prefix ('<prefix>/*'); a file server answers GET
        for m in re.finditer(r"\b(\w+)\.(PathPrefix|Path|Methods|NewRoute|Host|Schemes|Headers|Queries)\(", l):
            rl = local(m.group(1), i)
            if not is_web or (rl not in routers and m.group(1) not in ("r", "router", "mux")):
                continue
            j, rpath, prefix, rmeths, hargs, hclose = lo + m.start(1) + len(m.group(1)), None, False, [], None, None
            while True:
                cm = re.match(r"\s*\.\s*(\w+)\(", text[j:j + 400])
                if not cm:
                    break
                cargs, cclose = _call_args(text, j + cm.end() - 1)
                if cclose is None:
                    break
                if cm.group(1) in ("PathPrefix", "Path") and cargs:
                    rpath, prefix = literal(cargs[0][1]), cm.group(1) == "PathPrefix"
                elif cm.group(1) == "Methods":
                    rmeths += [x.upper() for _o, a in cargs or [] for x in re.findall(r"(?:http\.Method|\")(\w+)", a)]
                elif cm.group(1) in ("Handler", "HandlerFunc"):
                    if hargs is not None:
                        break
                    hargs, hclose = cargs, cclose  # HandlerFunc returns the *Route: matchers may follow it
                elif hargs is not None and cm.group(1) not in ("Methods", "Schemes", "Host", "Headers", "Queries", "Name"):
                    break
                elif cm.group(1) not in ("Schemes", "Host", "Headers", "Queries", "Name", "NewRoute"):
                    break                            # Subrouter(), Route(..): not a route of its own
                j = cclose + 1
            if hargs is None or rpath is None:
                continue
            if rl not in routers:
                add_router(rl, i, False)
            if prefix and hargs and handler_mount(i, rl, hargs, end_line(hclose)):
                continue
            mw_all = []
            handler, _strip = unwrap(hargs[-1][1] if hargs else "", mw_all)
            fileserver = re.search(r"\bFileServer(?:FS)?\(|\bhttp\.FS\(|\bServeFile\(", hargs[-1][1] if hargs else "")
            meths = list(dict.fromkeys(rmeths)) or (["GET"] if fileserver else ["ANY"])
            epath = (rpath.rstrip("/") + "/*") if prefix else rpath
            controls = mw_controls(mw_all, i, end_line(hclose))
            if handler.startswith("func"):
                bo = text.find("{", hargs[-1][0])
                bc = _match_close(text, bo) if bo >= 0 else None
                attrs = dict(handler_span=(sf.line_of_offset(hargs[-1][0]), sf.line_of_offset(bc) if bc is not None else i))
            else:
                attrs = dict(handler_ref=handler.split("(")[0][:120])
            for meth in meths:
                facts.add("entry_point", DET, _ev(sf, i, end_line(hclose)), file=sf.path, protocol="http", method=meth, path=epath, router=rl, route_controls=controls, **attrs)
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
                # RegisterAt(router, url, handlers ...fiber.Handler): the handlers run before the metrics handler
                ctl = mw_controls(args[2:], i, end_line(close))
                facts.add("entry_point", DET, _ev(sf, i, end_line(close)), file=sf.path, protocol="http", method="GET", path=literal(args[1][1]), router=local(args[0][1], i), route_controls=ctl, infrastructure=True, provided_by="prometheus middleware")
        # Depado/ginprom p := ginprom.New(ginprom.Path("/m")); p.Use(r) and zsais/go-gin-prometheus
        # p := ginprometheus.NewPrometheus("gin"); p.Use(r): Use sets the engine and registers the metrics route on it
        # p.UseWithAuth(r, gin.Accounts{..}) registers it behind gin's basic auth
        m = re.search(r"\b(\w+)\.(?:Use|UseWithAuth)\(\s*(\w+)\s*[,)]", l)
        if m and local(m.group(2), i) in routers and local(m.group(1), i) not in routers:
            pm = None
            for pm in re.finditer(r"\b" + re.escape(m.group(1)) + r"\s*:?=\s*&?(\w+)\.(New|NewPrometheus|NewWithConfig)\(", text[:lo]):
                pass
            pkg = _prom_pkg(sf, pm.group(1)) if pm else None
            if pkg and (pkg.endswith("/ginprom") or pkg.endswith("/go-gin-prometheus")):
                pargs, _pc = _call_args(text, pm.end() - 1)
                pth = next((literal(pa.group(1)) for _o, a in pargs or [] for pa in [re.search(r"\.Path\(\s*(\"[^\"]*\")\s*\)", a)] if pa), None)
                mpm = None
                for mpm in re.finditer(r"\b" + re.escape(m.group(1)) + r"\.MetricsPath\s*=\s*(\"[^\"]*\")", text[:lo]):
                    pass
                pth = pth or (literal(mpm.group(1)) if mpm else None)
                rc = []
                if ".UseWithAuth(" in m.group(0):
                    uargs, _uc = _call_args(text, lo + m.start(0) + m.group(0).index("("))
                    acct = uargs[1][1].strip() if uargs and len(uargs) > 1 else "accounts"
                    rc = mw_controls([(0, "gin.BasicAuth(" + acct + ")")], i, i)
                facts.add("entry_point", DET, _ev(sf, i), file=sf.path, protocol="http", method="GET", path=pth or "/metrics", router=local(m.group(2), i), route_controls=rc, infrastructure=True, provided_by="prometheus middleware")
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
        if not _BUILDER_METHOD_RX.search(t):
            return False                      # no table-naming call: nothing to record, skip the receiver lookups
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
            # A table given as a constant (From(usersTable), From(db.UsersTable)) is resolved to its value. The
            # operation is decided per call: a From inside the arguments of another call (Insert(..).Select(sq.Select(..)
            # .From("t"))) is a read; a From on the chain itself is a write when the chain updates or deletes.
            tabs = []
            mt = _masked(t)
            depth_at = lambda k: sum(1 if c == "(" else -1 for c in mt[:k] if c in "()")
            writes = any(depth_at(wm.start()) == 0 for wm in re.finditer(r"\.\s*(?:Insert|Update|Delete|Replace)\(", mt))
            for bm in re.finditer(r"\.\s*(From|Insert|Update|Delete|Replace|Into|Join|LeftJoin|RightJoin|InnerJoin|FullJoin|CrossJoin)\(\s*(?:goqu\.[IT]\(\s*)?(\"[A-Za-z_][\w.]*|[A-Za-z_][\w.]*\s*[,)])", t):
                arg = bm.group(2).rstrip(",) \t")
                if arg.startswith('"'):
                    table = arg[1:]                  # "users u": the table before its alias
                else:
                    vals = {v[0] for v in repo.trace_value(sf, arg, starts[start - 1])}
                    if len(vals) != 1 or not re.fullmatch(r"[A-Za-z_][\w.]*", next(iter(vals)) or ""):
                        continue
                    table = next(iter(vals))
                nested = depth_at(bm.start()) > 0
                tabs.append((bm.group(1), table.split(".")[-1], nested))
            if tabs:
                for meth, table, nested in dict.fromkeys(tabs):
                    op = "write" if (meth in ("Insert", "Update", "Delete", "Replace", "Into") or (meth == "From" and writes)) and not nested else "read"
                    facts.add("store_access", DET, _ev(sf, start), file=sf.path, technology=repo.sql_tech, operation=op, logical_name=table, method="query builder")
                continue
        m = re.search(r"\b\w+\." + SQL_METHODS + r"\(\s*" + CTX_ARG + r"(?:&\w+,\s*)?(?:`([^`]*)|\"((?:[^\"\\]|\\.)*))", t)
        if m and m.group(1) is None:              # a raw string runs to its backtick, a quoted one to its unescaped quote
            m = re.search(r"\b\w+\." + SQL_METHODS + r"\(\s*" + CTX_ARG + r"(?:&\w+,\s*)?\"((?:[^\"\\]|\\.)*)", t)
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
            main = sql_table(m.group(1))
            facts.add("store_access", DET, _ev(sf, start), file=sf.path, technology=repo.sql_tech, operation=sql_operation(m.group(1)), logical_name=main, method="sql")
            for table, op in sql_tables(m.group(1)):        # the tables it joins or selects from besides its own
                if table != main:
                    facts.add("store_access", DET, _ev(sf, start), file=sf.path, technology=repo.sql_tech, operation=op if op in ("read", "write") else "read", logical_name=table, method="sql")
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
