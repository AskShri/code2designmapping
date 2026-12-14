"""Python detector: Flask (apps, blueprints, url_prefix), FastAPI (apps, APIRouter prefixes,
include_router, Depends-based controls and dependency call edges), Django (urlpatterns, include,
view decorators), route decorators as controls, SQLAlchemy / SQLModel / Flask-SQLAlchemy / Django
ORM / mongoengine table resolution, raw SQL drivers, Redis, MongoDB, outbound HTTP and SDK clients,
gRPC, pydantic and ORM schemas, secrets and weaknesses.
Coverage statement: literal route paths and prefixes (one level of constant resolution); a session
write whose object cannot be traced to a model class is reported with an unresolved table.
"""
import fnmatch
import os
import re
from ..model import classify_control, is_csrf_exemption, is_optional_control, is_secret_name, evidence, BLOCKING_KINDS
from ..index import walk
from .py_orm import OrmWalker, model_class_defines, orm_info
from .common import manifest_engine, sql_operation, sql_table, sql_tables, named_sql_queries, sql_schema, is_local, looks_like_secret_literal, grpc_service_name

DET = "py@0.5"
STORE_PKGS = {"psycopg2": "postgres", "psycopg": "postgres", "asyncpg": "postgres", "aiopg": "postgres", "pymysql": "mysql", "mysql.connector": "mysql", "mysql": "mysql", "MySQLdb": "mysql", "aiomysql": "mysql", "sqlite3": "sqlite", "aiosqlite": "sqlite", "pyodbc": "mssql", "pymongo": "mongodb", "motor": "mongodb", "mongoengine": "mongodb", "flask_pymongo": "mongodb", "flask_mongoengine": "mongodb", "redis": "redis", "aioredis": "redis", "flask_caching": "unknown", "pymemcache": "memcached", "elasticsearch": "elasticsearch", "kafka": "kafka", "confluent_kafka": "kafka", "aiokafka": "kafka", "pika": "rabbitmq", "aio_pika": "rabbitmq", "kombu": "rabbitmq", "celery": "unknown", "sqlalchemy": "unknown", "flask_sqlalchemy": "unknown", "sqlmodel": "unknown", "peewee": "unknown", "tortoise": "unknown", "django.db": "unknown", "databases": "unknown", "langchain_google_alloydb_pg": "postgres", "langchain_postgres": "postgres", "pgvector": "postgres", "chromadb": "unknown", "pinecone": "unknown", "qdrant_client": "unknown", "weaviate": "unknown"}
SDK_PKGS = {"stripe": ("Stripe API", "api.stripe.com", "system"), "twilio": ("Twilio API", "api.twilio.com", "system"), "sendgrid": ("SendGrid API", "api.sendgrid.com", "system"), "openai": ("OpenAI API", "api.openai.com", "llm_api"), "anthropic": ("Anthropic API", "api.anthropic.com", "llm_api"), "google.generativeai": ("Google Gemini API", "generativelanguage.googleapis.com", "llm_api"), "cohere": ("Cohere API", "api.cohere.ai", "llm_api"), "langchain_openai": ("OpenAI API", "api.openai.com", "llm_api"), "langchain_anthropic": ("Anthropic API", "api.anthropic.com", "llm_api"), "langchain_google_genai": ("Google Gemini API", "generativelanguage.googleapis.com", "llm_api"), "langchain_google_vertexai": ("Google Vertex AI", None, "llm_api"), "vertexai": ("Google Vertex AI", None, "llm_api"), "google.genai": ("Google Gemini API", "generativelanguage.googleapis.com", "llm_api"), "groq": ("Groq API", "api.groq.com", "llm_api"), "mistralai": ("Mistral API", "api.mistral.ai", "llm_api"), "huggingface_hub": ("Hugging Face API", "huggingface.co", "llm_api"), "boto3": ("AWS SDK", None, "system"), "botocore": ("AWS SDK", None, "system"), "google.cloud": ("Google Cloud APIs", None, "system"), "slack_sdk": ("Slack API", "slack.com", "system"), "github": ("GitHub API", "api.github.com", "system"), "sentry_sdk": ("Sentry", None, "system"), "smtplib": ("SMTP mail relay", None, "system"), "emails": ("SMTP mail relay", None, "system"), "aiosmtplib": ("SMTP mail relay", None, "system"), "fastapi_mail": ("SMTP mail relay", None, "system"), "flask_mail": ("SMTP mail relay", None, "system"), "opentelemetry.exporter": ("OTLP collector", None, "system")}
HTTP_CLIENT_PKGS = {"requests", "httpx", "aiohttp", "urllib3", "urllib.request", "urllib"}

WRITE_RX = re.compile(r"^(add_texts|add_documents|from_documents|add|add_all|commit|insert|insert_one|insert_many|update|update_one|update_many|replace_one|delete|delete_one|delete_many|save|create|bulk_create|set|hset|setex|lpush|rpush|sadd|incr|delete|execute|put_object|upload_file|put_item|send_message|publish|produce|basic_publish|index|remove|merge|flush)$")
READ_RX = re.compile(r"^(similarity_search|similarity_search_with_score|max_marginal_relevance_search|as_retriever|from_instance|get|query|filter|all|first|one|find|find_one|find_many|aggregate|count|count_documents|fetchone|fetchall|fetch|select|hget|hgetall|mget|lrange|smembers|get_object|get_item|scan|search|exists|keys)$")
for _k in ("sqlalchemy", "flask_sqlalchemy", "sqlmodel", "peewee", "tortoise", "django.db", "databases"):
    STORE_PKGS[_k] = "sql"
STORE_PKGS.pop("celery", None); STORE_PKGS.pop("flask_caching", None)
STORE_PKGS.update({"rq": "redis", "flask_redis": "redis", "opensearchpy": "elasticsearch", "google.cloud.storage": "gcs", "google.cloud.firestore": "unknown", "cassandra": "unknown"})
HTTP_VERBS = ("get", "post", "put", "patch", "delete", "head", "options")
REST_PKGS = ("flask_restful", "flask_restx", "flask_restplus", "flask_smorest")
MODEL_BASES = re.compile(r"\b(db\.Model|models\.Model|Model|Base|DeclarativeBase|SQLModel|Document|DynamicDocument|EmbeddedDocument)\b")
DJANGO_USER_BASES = re.compile(r"\b(AbstractUser|AbstractBaseUser)\b")
SCHEMA_BASES = re.compile(r"\b(BaseModel|SQLModel|Schema|FlaskForm|Form|ModelForm|Serializer|ModelSerializer|BaseSettings|TypedDict)\b")
SESSION_RX = re.compile(r"(^|\.)(session|db_session|sess|async_session|db\.session|dbsession|_session)$", re.I)
SESSION_WRITE = {"add", "add_all", "delete", "merge", "bulk_save_objects", "bulk_insert_mappings", "bulk_update_mappings"}
SESSION_READ = {"get", "query", "scalar", "scalars", "first_or_404", "get_or_404", "one_or_404", "paginate", "get_one"}
SESSION_EXEC = {"execute", "exec"}
SESSION_TYPES = {"Session", "AsyncSession", "scoped_session", "async_scoped_session"}
SESSION_CTOR = r"(?:await\s+)?(?:[\w.]+\.)?(?:\w*[Ss]ession(?:Local|_?[Ff]actory|[Mm]aker)?\w*)\("
SEGMENT_TECH = {"elasticsearch": "elasticsearch", "es": "elasticsearch", "opensearch": "elasticsearch", "redis": "redis", "redis_client": "redis", "mongo": "mongodb", "memcache": "memcached", "s3": "s3"}
DB_URL_TECH = [("postgres", "postgres"), ("mysql", "mysql"), ("mariadb", "mysql"), ("sqlite", "sqlite"), ("mssql", "mssql"), ("oracle", "sql"), ("mongodb", "mongodb")]
STRING_RX = r"[rbfu]{0,2}(?:'''|\"\"\"|'|\")"
# Flask request hooks: <router>.before_request / <blueprint>.before_app_request, as a decorator or a call
HOOK_RX = re.compile(r"^([\w.]+)\.before_(app_)?request$")
_HOOK_STATUS = r"(?:40[13]\b|[\w.]*(?:UNAUTHORIZED|FORBIDDEN)\b)"
_HOOK_DENY = re.compile(r"\babort\(\s*" + _HOOK_STATUS + r"|\braise\s+[\w.]*(?:Unauthorized|Forbidden|PermissionDenied|NotAuthenticated|AuthenticationFailed)\b|(?:,|\bstatus(?:_code)?\s*=)\s*" + _HOOK_STATUS + r"|\blogin_manager\.unauthorized\(")
_HOOK_REDIRECT = re.compile(r"\bredirect\(")
_HOOK_IDENT = re.compile(r"is_authenticated|is_anonymous|current_user|logged_?in|\buser(?:_?id)?\b|authorization|api[_-]?key|token|jwt|bearer|credential|\bsession\b|\bauth\b", re.I)
_HOOK_NEG = re.compile(r"\bnot\b|\bis\s+None\b|==\s*None\b|!=|is_anonymous")
_HOOK_EXEMPT = re.compile(r"\brequest\.(?:endpoint|path|blueprint|url_rule|full_path)\b")
_HOOK_ENFORCER = re.compile(r"^(verify|require|check|ensure|validate|authenticate|enforce|assert|login_required)", re.I)


def _ev(sf, start, end=None, symbol=None):
    return evidence(sf, start, end, DET, symbol)


_RX_GROUP_BODY = r"(?:[^()]|\((?:[^()]|\([^()]*\))*\))*"


def _regex_route(rx):
    """A Django re_path()/url() regex as a path template: anchors dropped, (?P<name>...) -> {name},
    other groups -> {param}, optional slash and escapes resolved."""
    p = re.sub(r"^\^", "", rx)
    p = re.sub(r"(\$|\\Z)$", "", p)
    p = re.sub(r"\(\?P<(\w+)>" + _RX_GROUP_BODY + r"\)\??", r"{\1}", p)
    p = re.sub(r"\((?:\?[:=!])?" + _RX_GROUP_BODY + r"\)\??", "{param}", p)
    p = p.replace("/?", "/")
    return re.sub(r"\\(.)", r"\1", p)


_INCLUDE_RX = re.compile(r"\binclude\(\s*(?:\(\s*)?(?:['\"]([\w.]+)['\"]|([A-Za-z_][\w.]*)\s*[,)])")


def _include_file(idx, sf, m):
    """The urls module an include(...) names (an _INCLUDE_RX match): a dotted string or an imported module object."""
    if m.group(1):
        return idx._py_module(sf, m.group(1))
    parts = m.group(2).split(".")
    for k in range(len(parts), 0, -1):
        spec = sf.bindings.get(".".join(parts[:k]))
        if spec:
            mod, _, name = spec.partition(":")
            dotted = ((mod.rstrip(".") + "." + name) if not mod.endswith(".") else mod + name) if name else mod
            return idx._py_module(sf, ".".join([dotted] + parts[k:]))
    return None


def _ns_path(repo, args):
    """The path of a flask-restx Namespace(name, path=...) / api.namespace(name, path=...): path=, else '/' + name."""
    if _kwarg(args, "path"):
        return repo.const(_kwarg(args, "path"))
    first = re.match(r"\(\s*[rbfu]{0,2}(['\"])(.*?)\1", args or "")
    return "/" + first.group(2) if first else None


def _lit(text):
    """String literal value of an expression text, else None."""
    m = re.match(r"^\s*[rbfu]{0,2}(['\"])(.*?)\1\s*$", text or "", re.S)
    return m.group(2) if m else None


def _receiver_is_call(n):
    """True when the call's function is an attribute of another call's result: a(...).b(...)."""
    fn = n.child_by_field_name("function")
    return fn is not None and fn.type == "attribute" and fn.child_by_field_name("object") is not None and fn.child_by_field_name("object").type == "call"


def _inner_of_chain(n):
    """True when this call's result is the receiver of an enclosing call: the inner a(...) of a(...).b(...)."""
    p = n.parent
    return p is not None and p.type == "attribute" and p.child_by_field_name("object") == n and p.parent is not None and p.parent.type == "call" and p.parent.child_by_field_name("function") == p


def _chain(text):
    """Dotted names of a call chain with arguments removed: db.users.find({"a.b": 1}).count -> [db, users, find, count]."""
    out, depth, cur = [], 0, ""
    for ch in text:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif depth == 0:
            if ch == ".":
                out.append(cur); cur = ""
            else:
                cur += ch
    out.append(cur)
    return [x for x in out if re.match(r"^\w+$", x)]


_MONGO_NAV_RX = re.compile(r"""\.get_(?:database|collection)\(\s*[rbu]?['"]([\w.$-]+)['"][^()]*\)|\.get_default_database\(\s*\)|\[\s*[rbu]?['"]([\w.$-]+)['"]\s*\]|\.(\w+)(?!\w|\()|\[[^\]]*\]""")


def _mongo_nav(text):
    """pymongo/motor navigation after a root name: client["shop"].get_collection("users") -> ("client", ["shop", "users"], True).
    A step is a literal subscript, get_database/get_collection("x") (name), get_default_database() or a
    non-literal subscript (None), or a plain attribute. The flag says the whole text was navigation (no other call)."""
    text = re.sub(r"\s+", "", text or "")
    m = re.match(r"^(\w+)", text)
    if not m:
        return None, [], False
    pos, steps = m.end(), []
    while pos < len(text):
        mm = _MONGO_NAV_RX.match(text, pos)
        if not mm:
            return m.group(1), steps, False
        steps.append(mm.group(1) or mm.group(2) or mm.group(3))
        pos = mm.end()
    return m.group(1), steps, True


def _callee_is_class(rt):
    callee = rt.split("(")[0].strip()
    return callee.split(".")[-1][:1].isupper()


def _kwarg(argtext, name):
    m = re.search(r"\b" + name + r"\s*=\s*((?:[^,()\[\]]|\([^()]*\)|\[[^\[\]]*\])+)", argtext or "")
    return m.group(1).strip() if m else None


def _kwarg_nested(argtext, name):
    """Like _kwarg, for values with brackets nested to any depth: dependencies=[Security(f, scopes=["a"])]."""
    m = re.search(r"\b" + name + r"\s*=\s*", argtext or "")
    if not m:
        return None
    depth, i, quote = 0, m.end(), None
    while i < len(argtext):
        ch = argtext[i]
        if quote:
            if ch == "\\":
                i += 1
            elif ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif ch == "," and depth == 0:
            break
        i += 1
    return argtext[m.end():i].strip() or None


# Depends(f) / Security(f, scopes=[...]): group 1 the marker, 2 the dependency, 3 the scopes expression
DEP_RX = re.compile(r"\b(Depends|Security)\(\s*([\w.]+)\s*(?:,\s*scopes\s*=\s*(\[[^\]]*\]|\([^)]*\)|[\w.]+))?")
# fastapi.security scheme classes: an instance used as a dependency authenticates the caller
SECURITY_SCHEMES = {"OAuth2PasswordBearer", "OAuth2AuthorizationCodeBearer", "OAuth2", "OpenIdConnect", "HTTPBearer", "HTTPBasic", "HTTPDigest", "APIKeyHeader", "APIKeyQuery", "APIKeyCookie"}


def _deps_in(text):
    """[(dependency expression, scopes text or None)] for every Depends()/Security() in `text`."""
    out = []
    for m in DEP_RX.finditer(text or ""):
        scopes = m.group(3) if m.group(1) == "Security" and m.group(3) and m.group(3) not in ("[]", "()", "None") else None
        dep = _Dep(m.group(2))
        # Depends(get_user(required=False)): a factory asked for the variant that lets anonymous callers through
        fm = re.match(r"\s*\(([^()]*)\)", (text or "")[m.end(2):])
        dep.optional = bool(fm and re.search(r"\b(required|auto_error|strict)\s*=\s*False\b|\b(optional|anonymous)\s*=\s*True\b", fm.group(1)))
        dep.factory = bool(fm)
        out.append((dep, scopes))
    return out


class _Dep(str):
    """A dependency expression; `optional` marks a factory call made with required=False."""
    optional = False
    factory = False


SQL_EXPR_HELPERS = {"func", "select", "col", "text", "and_", "or_", "not_", "insert", "update", "delete", "literal", "column", "table", "case", "cast", "desc", "asc", "exists", "Field", "Relationship"}


SQL_STATEMENT_BUILDERS = {"select", "func", "col", "text", "and_", "or_", "not_", "literal", "column", "case", "cast", "desc", "asc", "exists", "insert", "update", "delete", "join", "outerjoin", "union"}


def _first_arg(args):
    """Text of the first argument of a call's argument text (without the opening parenthesis)."""
    depth, first = 0, ""
    for ch in args:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth < 0:
                break
        elif ch == "," and depth == 0:
            break
        first += ch
    return first


def _named_sql_scope(args):
    """The file or directory an aiosql/PugSQL loader reads: the last path segment of the last string literal of
    its first argument (SQL / "users.sql" -> users.sql; Path(__file__).parent / "sql" -> sql), else None."""
    first = _first_arg(args)
    lits = re.findall(r"[rbuf]*['\"]([^'\"]*)['\"]", first)
    segs = [x for x in (lits[-1].replace("\\", "/").split("/") if lits else []) if x and x != "."]
    return segs[-1] if segs else None


def _named_sql_anchor(f, args):
    """Repository path a loader argument names when it is built from the module's own location:
    Path(__file__).parent / "q.sql", Path(__file__).resolve().parent.parent / "sql",
    os.path.join(os.path.dirname(__file__), "sql"); else None."""
    first = _first_arg(args)
    m = re.search(r"__file__\s*\)((?:\s*\.\s*(?:resolve|absolute)\(\s*\))*)((?:\s*\.\s*parent\b)*)", first)
    if not m:
        return None
    ups = m.group(2).count("parent") if "Path" in first[:m.start()] else 0
    ups += len(re.findall(r"\bdirname\(", first[:m.start()]))
    if ups < 1:
        return None
    d = os.path.dirname(f)
    for _ in range(ups - 1):
        d = os.path.dirname(d)
    lits = re.findall(r"[rbuf]*['\"]([^'\"]*)['\"]", first[m.end():])
    segs = [x for lit in lits for x in lit.replace("\\", "/").split("/") if x and x != "."]
    return os.path.normpath(os.path.join(d, *segs)).replace(os.sep, "/").lstrip("./") if segs else (d or ".")


def _in_named_sql_scope(path, scope, ns, full=None):
    """True when the .sql file at `path` is one a loader of `scope` exposes under namespace `ns` (`full`: the
    repository path the loader reads, when known)."""
    if full is not None:
        if full.endswith(".sql"):
            return path == full and not ns
        rel = path[len(full) + 1:] if full != "." and path.startswith(full + "/") else (path if full == "." else None)
        return rel is not None and rel.split("/")[:-1] == ns
    parts = path.split("/")
    if scope is None:
        base = 0
    elif scope.endswith(".sql"):
        return parts[-1] == scope and not ns
    elif scope in parts[:-1]:
        base = len(parts) - 1 - parts[:-1][::-1].index(scope)
    else:
        return False
    return parts[base:-1] == ns if scope is not None else (not ns or parts[-1 - len(ns):-1] == ns)


def _balanced(text, start, limit=1200):
    """The expression starting at `start`: up to the end of line once brackets balance."""
    depth, i = 0, start
    while i < len(text) and i - start < limit:
        ch = text[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "\n" and depth <= 0:
            break
        i += 1
    return text[start:i]


def _vt(text):
    """'4.2.7' -> (4, 2, 7); missing parts are 0."""
    parts = [int(p) for p in re.findall(r"\d+", text)[:3]]
    return tuple(parts + [0] * (3 - len(parts)))


def _version_bounds(spec):
    """(lowest version, exclusive upper bound) a requirement specifier allows, each a 3-tuple or None when
    unbounded: ==4.2.7, ~=4.2, >=4.2,<5, <5, Poetry ^4.2 / ~4.2 / 4.2, 4.* wildcards."""
    lo = hi = None
    for clause in re.split(r"[,|]|\s+(?=[<>=~^!])", spec or ""):
        m = re.match(r"\s*(===|==|~=|>=|<=|!=|>|<|\^|~|=)?\s*v?(\d+(?:\.\d+)*)(\.\*)?\s*$", clause)
        if not m:
            continue
        op, raw, star = m.group(1) or "==", m.group(2), m.group(3)
        nums = [int(p) for p in raw.split(".")]
        v = _vt(raw)

        def bump(i):
            return tuple(v[:i]) + (v[i] + 1,) + (0,) * (2 - i)
        if op == "!=":
            continue
        if op in ("==", "===", "="):
            a, b = (v, bump(len(nums) - 1)) if star else (v, bump(min(len(nums), 3) - 1) if len(nums) < 3 else v[:2] + (v[2] + 1,))
        elif op == "~=":
            a, b = v, bump(max(len(nums) - 2, 0))
        elif op == "^":
            i = next((k for k, x in enumerate(nums) if x), len(nums) - 1)
            a, b = v, bump(min(i, 2))
        elif op == "~":
            a, b = v, bump(1 if len(nums) >= 2 else 0)
        elif op in (">=", ">"):
            a, b = v, None
        elif op == "<":
            a, b = None, v
        else:                                      # <=
            a, b = None, v[:2] + (v[2] + 1,)
        if a is not None:
            lo = a if lo is None else max(lo, a)
        if b is not None:
            hi = b if hi is None else min(hi, b)
    return lo, hi


def _py_requirement(idx, pkg):
    """(lowest, exclusive upper bound) of the versions of a Python dependency the project allows, each a 3-tuple or
    None when unbounded or unknown; None when the dependency is not listed. A lock file (poetry.lock, uv.lock,
    Pipfile.lock) pins the version; otherwise the requirements files (following `-r other.txt`),
    requirements/*.txt, pyproject.toml (Poetry keys and inline tables, PEP 621 lists), Pipfile, setup.cfg and
    setup.py give the specifier."""
    name_rx = re.escape(pkg).replace(r"\-", "[-_]")
    for lock in ("poetry.lock", "uv.lock", "pdm.lock"):
        try:
            with open(os.path.join(idx.root, lock), encoding="utf-8", errors="replace") as fh:
                text = fh.read(2000000)
        except OSError:
            continue
        m = re.search(r"(?im)^name\s*=\s*['\"]" + name_rx + r"['\"]\s*\nversion\s*=\s*['\"]([\d.]+)", text)
        if m:
            v = _vt(m.group(1))
            return v, v[:2] + (v[2] + 1,)
    try:
        with open(os.path.join(idx.root, "Pipfile.lock"), encoding="utf-8", errors="replace") as fh:
            m = re.search(r"(?is)['\"]" + name_rx + r"['\"]\s*:\s*\{[^{}]*?['\"]version['\"]\s*:\s*['\"]==([\d.]+)", fh.read(2000000))
            if m:
                v = _vt(m.group(1))
                return v, v[:2] + (v[2] + 1,)
    except OSError:
        pass
    seen, todo, found = set(), [], None
    for rel in idx.config_files:
        b = os.path.basename(rel)
        if b.startswith(("requirements", "pyproject.toml", "Pipfile", "setup.cfg")) and not b.endswith(".lock"):
            todo.append(rel)
    for extra in ("setup.py", "setup.cfg"):
        if os.path.isfile(os.path.join(idx.root, extra)):
            todo.append(extra)
    req_dir = os.path.join(idx.root, "requirements")
    if os.path.isdir(req_dir):
        todo += sorted("requirements/" + f for f in os.listdir(req_dir) if f.endswith((".txt", ".in")))
    # the name must end there (django-environ is not Django); then the specifier: `==4.2`, `>=4.2,<5`, a Poetry
    # value `= "^4.2"` or inline table `= {version = "^4.2", ...}`
    rx = re.compile(r"(?im)(?:^[ \t]*|[\[(,][ \t]*)['\"]?" + name_rx + r"(?![\w.-])(?:\[[^\]]*\])?['\"]?[ \t]*(=[ \t]*\{[^}\n]*\}|=[ \t]*['\"][^'\"\n]*['\"]|[<>=~!^][^;#'\"\n]*)?")
    while todo:
        rel = os.path.normpath(todo.pop(0))
        if rel in seen:
            continue
        seen.add(rel)
        try:
            with open(os.path.join(idx.root, rel), encoding="utf-8", errors="replace") as fh:
                text = fh.read(200000)
        except OSError:
            continue
        for inc in re.findall(r"(?m)^\s*-[rc]\s*(\S+)", text):
            todo.append(os.path.join(os.path.dirname(rel), inc))
        for m in rx.finditer(text):
            spec = (m.group(1) or "").strip()
            if spec.startswith("=") and not spec.startswith("=="):
                body = spec[1:].strip()
                vm = re.search(r"\bversion\s*=\s*['\"]([^'\"]*)['\"]", body) if body.startswith("{") else None
                spec = vm.group(1) if vm else body.strip("'\"") if not body.startswith("{") else ""
            bounds = _version_bounds(spec)
            if found is None or (bounds != (None, None) and found == (None, None)):
                found = bounds
            if found != (None, None):
                return found
    return found


class _Repo:
    """Repo-wide Python knowledge shared by every file: ORM models, schema classes, dependency
    aliases, string constants and the database engine."""

    def __init__(self, idx):
        self.idx = idx
        self.files = [sf for sf in idx.files.values() if sf.lang == "python" and not sf.is_test]
        self.models = {}       # class name -> (logical table name, file, line, end, kind)  (one per name; see model_key)
        self.model_defs = {}   # (file, class) -> the same tuple, for every model class (two apps may define the same name)
        self._model_names = {} # class name -> [(file, class)]
        self._model_views = {}
        self.schemas = {}      # class name -> (file, line, end)
        self.config_schemas = set()  # schema classes that are settings or TypedDicts, never a parsed request body
        self.dep_alias = {}    # alias name -> (dependency function name, annotated type, file)
        self.alias_scopes = {} # alias name -> scopes text of `Annotated[T, Security(f, scopes=[...])]`
        self.schemes = {}      # (file, name) -> enforcing?  for `name = OAuth2PasswordBearer(...)` and the like
        self.fn_params = {}    # (file, function name) -> parameter list text, for files that use Depends/Security
        self.constants = {}    # NAME -> string value (only when unique in the repo)
        self.rq = any("rq" in {v.split(":")[0] for v in sf.bindings.values()} for sf in self.files)
        seen_const = {}
        for sf in self.files:
            for (f, cls), info in idx.classes.classes.items():
                pass
            for m in re.finditer(r"^(\w+)\s*=\s*(?:[\w.]+\.)?Annotated\[\s*([\w.\[\], |]+?)\s*,\s*((?:Depends|Security)\(\s*([\w.]*)\s*[,)][^\n]*)", sf.text, re.M):
                self.dep_alias[m.group(1)] = (m.group(4), m.group(2).split("[")[0].split(".")[-1], sf.path)
                scoped = [sc for _d, sc in _deps_in(m.group(3)) if sc]
                if scoped:
                    self.alias_scopes[m.group(1)] = scoped[0]
            if "Depends" in sf.text or "Security" in sf.text:
                for m in re.finditer(r"^(\w+)\s*(?::[^=\n]+)?=\s*(?:[\w.]+\.)?(\w+)\(([^\n]*)", sf.text, re.M):
                    if m.group(2) in SECURITY_SCHEMES:
                        self.schemes[(sf.path, m.group(1))] = not re.search(r"auto_error\s*=\s*False", m.group(3))
                for m in re.finditer(r"^[ \t]*(?:async[ \t]+)?def[ \t]+(\w+)[ \t]*\(", sf.text, re.M):
                    self.fn_params.setdefault((sf.path, m.group(1)), _balanced(sf.text, m.end() - 1, 4000))
            for m in re.finditer(r"^\s*([A-Z][A-Z0-9_]{2,})\s*(?::\s*[\w.\[\] |]+)?\s*=\s*[rbfu]{0,2}(['\"])([^'\"\n]*)\2\s*$", sf.text, re.M):
                seen_const.setdefault(m.group(1), set()).add(m.group(3))
        self.constants = {k: sorted(v)[0] for k, v in seen_const.items() if len(v) == 1}
        # settings fields: `api_prefix: str = "/api"` in a settings class, read as settings.api_prefix
        seen_field = {}
        for sf in self.files:
            for m in re.finditer(r"^[ \t]+([a-z_][a-z0-9_]{2,})\s*:\s*(?:Optional\[)?str\]?\s*=\s*(['\"])([^'\"\n]*)\2\s*$", sf.text, re.M):
                seen_field.setdefault(m.group(1), set()).add(m.group(3))
        self.fields = {k: sorted(v)[0] for k, v in seen_field.items() if len(v) == 1}
        self.django_apps = self._django_apps()
        self.celery_tasks = {m.group(1) for sf in self.files if "task" in sf.text
                             for m in re.finditer(r"^[ \t]*@(?:\w+\.)?(?:shared_task|task)\b[^\n]*\n(?:[ \t]*@[^\n]*\n)*[ \t]*(?:async[ \t]+)?def[ \t]+(\w+)", sf.text, re.M)}
        self._django_settings()
        # helpers that pass their first parameter on to django.shortcuts.get_object_or_404 / get_list_or_404
        self.or_404_wrappers = set()
        for sf in self.files:
            if "_or_404(" in sf.text:
                for m in re.finditer(r"^[ \t]*(?:async[ \t]+)?def[ \t]+(\w+)\(\s*(\w+)[^)]*\)[^:\n]*:\n((?:[ \t]+.*\n|\n)*)", sf.text + "\n", re.M):
                    if re.search(r"\bget_(?:object|list)_or_404\(\s*" + re.escape(m.group(2)) + r"\s*[,)]", m.group(3)):
                        self.or_404_wrappers.add(m.group(1))
        self._model_classes(idx)
        self.django_user_key = self.model_key(None, f"{self.django_user_app}.{self.django_user_model}") if self.django_user_model else None
        if self.django_user_key:                           # the swapped user model's own table name (db_table)
            self.django_user_table = self.model_defs[self.django_user_key][0]
        self.tech = self._engine()
        self.drf_defaults = [] # [(settings file, line, permission class names)] of REST_FRAMEWORK['DEFAULT_PERMISSION_CLASSES']
        for sf in self.files:
            if sf.path.endswith("settings.py") or "/settings/" in sf.path:
                m = re.search(r"['\"]DEFAULT_PERMISSION_CLASSES['\"]\s*:\s*[\[(]([^\])]*)[\])]", sf.text)
                if m:
                    self.drf_defaults.append((sf.path, sf.line_of_offset(m.start()), [x.strip().strip("'\"").split(".")[-1] for x in m.group(1).split(",") if x.strip()]))
        # REST_FRAMEWORK['DEFAULT_AUTHENTICATION_CLASSES']: authenticate() runs for every DRF view
        self.drf_auth = []
        for sf in self.files:
            if sf.path.endswith("settings.py") or "/settings/" in sf.path:
                m = re.search(r"['\"]DEFAULT_AUTHENTICATION_CLASSES['\"]\s*:\s*[\[(]([^\])]*)[\])]", sf.text)
                for dotted in re.findall(r"['\"]([\w.]+)['\"]", m.group(1)) if m else ():
                    mod, _, cls = dotted.rpartition(".")
                    tgt = next((x for x in self.files if x.path[:-3].replace("/", ".").endswith(mod) and re.search(r"^class\s+" + cls + r"\b", x.text, re.M)), None)
                    if tgt is not None:
                        cm = re.search(r"^class\s+" + cls + r"\b", tgt.text, re.M)
                        self.drf_auth.append((tgt, tgt.line_of_offset(cm.start()), cls))
        # DRF serializers: class name -> (models named by Meta.model, nested serializer names)
        self.serializers = {}
        for sf in self.files:
            for cm in re.finditer(r"^class\s+(\w+)\(([^)]*(?:Serializer|RelatedField)[^)]*)\):\n((?:[ \t]+.*\n|\n)*)", sf.text, re.M):
                self.serializers[cm.group(1)] = (re.findall(r"^\s+model\s*=\s*(\w+)", cm.group(3), re.M) + re.findall(r"\b([A-Z]\w*)\.objects\b", cm.group(3)),
                                                 re.findall(r"=\s*(\w+)\(", cm.group(3)))
        self.ns_paths = {}     # (file, name) -> path of a flask-restx Namespace(...) built there
        for sf in self.files:
            if "Namespace(" in sf.text:
                for m in re.finditer(r"^(\w+)\s*=\s*(?:\w+\.)?Namespace(\(.*)$", sf.text, re.M):
                    self.ns_paths[(sf.path, m.group(1))] = _ns_path(self, _balanced(sf.text, sf.text.index(m.group(2), m.start()))) or ""
        # Django: which urlconfs are roots (named by ROOT_URLCONF) and which are reached through include()
        self.root_urlconfs, self.included_urlconfs = set(), set()
        self.imported_url_lists = set()   # (file, name) of URL list variables another module imports and include()s
        for sf in self.files:
            if "include(" in sf.text:
                for m in re.finditer(r"\binclude\(\s*(?:\(\s*)?([A-Za-z_]\w*)\s*[,)]", sf.text):
                    if m.group(1) in sf.bindings and not re.search(r"^" + m.group(1) + r"\s*(?::[^=\n]+)?\+?=", sf.text, re.M):
                        tf, sym = idx.resolve_symbol(sf, sf.bindings[m.group(1)])
                        if tf and sym and tf != sf.path:
                            self.imported_url_lists.add((tf, sym))
        for sf in self.files:
            for m in re.finditer(r"^[ \t]*ROOT_URLCONF\s*(?::\s*[\w.]+\s*)?=\s*['\"]([\w.]+)['\"]", sf.text, re.M):
                t = idx._py_module(sf, m.group(1))
                if t:
                    self.root_urlconfs.add(t)
            if re.search(r"^urlpatterns\s*(\+)?=", sf.text, re.M):
                for m in _INCLUDE_RX.finditer(sf.text):
                    t = _include_file(idx, sf, m)
                    if t and t != sf.path:
                        self.included_urlconfs.add(t)

    def resolve_base(self, f, name):
        """(file, class) of a base class name used in file f: the same file, the import binding, else the
        only Python class of that name in the repository."""
        C = self.idx.classes.classes
        if (f, name) in C:
            return (f, name)
        sf = self.idx.files.get(f)
        if sf is not None and name in sf.bindings:
            tf, sym = self.idx.resolve_symbol(sf, sf.bindings[name])
            if tf and (tf, sym or name) in C:
                return (tf, sym or name)
        hits = self._class_by_name.get(name, [])
        return hits[0] if len(hits) == 1 else None

    def model_app(self, key):
        """Django app label of the model class key = (file, class): Meta.app_label, else the installed application
        that contains the module."""
        table, f, start, end = self.model_defs[key][:4]
        body = "\n".join(self.idx.files[f].lines[start - 1:end])
        lm = re.search(r"\bapp_label\s*=\s*['\"](\w+)['\"]", body)
        d = f.split("/")
        return lm.group(1) if lm else (self._django_app_label(f, self.django_apps) or (d[-3] if len(d) >= 3 and d[-2] == "models" else d[-2] if len(d) >= 2 else ""))

    def model_key(self, f, ref):
        """(file, class) of the model a name used in file f stands for: the only model of that name, one defined in
        f, the one f imports (`from .models import Tag`, `models.Tag`), or the one of the app an "app_label.Model"
        reference names. None when no model or several equally likely ones match."""
        ref = (ref or "").strip().strip("'\"")
        head, _, last = ref.rpartition(".")
        cands = self._model_names.get(last, [])
        if len(cands) <= 1:
            return cands[0] if cands else None
        sf = self.idx.files.get(f) if f is not None else None
        b = head.split(".")[0] if head else last
        if head and not (sf is not None and b in sf.bindings):
            # "shop.Tag": the app label decides, even when the referring file defines a Tag of its own
            hits = [k for k in cands if self.model_app(k) == head.split(".")[-1]]
            if len(hits) == 1:
                return hits[0]
        if f is not None and not head and (f, last) in self.model_defs:
            return (f, last)
        if sf is not None and b in sf.bindings:
            tf, sym = self.idx.resolve_symbol(sf, sf.bindings[b])
            if tf and (tf, last) in self.model_defs:
                return (tf, last)
            if tf:                                        # a package that re-exports its models (models/__init__.py)
                pkg = re.sub(r"(/__init__)?\.py$", "", tf) + "/"
                hits = [k for k in cands if k[0].startswith(pkg)]
                return hits[0] if len(hits) == 1 else None
        if head:                                          # "blog.Tag": the model of app label blog
            hits = [k for k in cands if self.model_app(k) == head.split(".")[-1]]
            if len(hits) == 1:
                return hits[0]
        if f is not None:                                 # a model of the same application (the module's own package)
            hits = [k for k in cands if os.path.dirname(k[0]) == os.path.dirname(f)]
            if len(hits) == 1:
                return hits[0]
        return None

    def models_view(self, f):
        """{class name: model tuple} as seen from file f: a name two apps define resolves through f's imports."""
        if f in self._model_views:
            return self._model_views[f]
        view = dict(self.models)
        for name, keys in self._model_names.items():
            if len(keys) > 1:
                k = self.model_key(f, name)
                if k:
                    view[name] = self.model_defs[k]
        self._model_views[f] = view
        return view

    def _model_classes(self, idx):
        """ORM model classes, decided over the whole inheritance graph so file order does not matter:
        a class is a table when a framework base or a repository base that is a model (or an abstract model
        base) says so, unless it is abstract itself or a SQLModel class without table=True."""
        info_of, self._class_by_name = {}, {}
        for (f, cls), info in sorted(idx.classes.classes.items()):
            sf = idx.files.get(f)
            if sf is None or sf.lang != "python" or sf.is_test:
                continue
            info_of[(f, cls)] = info
            self._class_by_name.setdefault(cls, []).append((f, cls))
        direct, table, abstract, nontable, bases = {}, {}, {}, {}, {}
        for key, info in info_of.items():
            f, cls = key
            sf = idx.files[f]
            header = info["header"]
            body = "\n".join(sf.lines[info["start"] - 1:info["end"]])
            base_names = [b for b, _ in info["bases"]]
            bases[key] = [k for k in (self.resolve_base(f, b) for b in base_names) if k in info_of and k != key]
            direct[key] = (bool(MODEL_BASES.search(header) or DJANGO_USER_BASES.search(header))) and not re.search(r"\b(BaseModel|FlaskForm|Form|Schema)\b", header)
            table[key] = bool(re.search(r"\btable\s*=\s*True\b", header))
            nontable[key] = ("SQLModel" in header or re.search(r"\btable\s*=", header)) and not table[key]
            abstract[key] = bool(re.search(r"^[ \t]+(?:abstract|__abstract__)\s*=\s*True\b", body, re.M)) or \
                (bool(re.match(r"^(Base|Model|BaseModel|DeclarativeBase|Document|TimestampMixin|\w+Mixin)$", cls)) and "__tablename__" not in body)
        # model-ish: carries ORM mapping (a table, or an abstract model base whose subclasses are tables)
        modelish = {k for k in info_of if (direct[k] or table[k]) and not nontable[k]}
        changed = True
        while changed:
            changed = False
            for k in sorted(info_of):
                if k not in modelish and not nontable[k] and any(b in modelish for b in bases[k]):
                    modelish.add(k); changed = True
        fw = {}
        for k in sorted(info_of, key=lambda k: self._depth(k, bases)):
            header = info_of[k]["header"]
            fw[k] = ("django" if re.search(r"\bmodels\.Model\b", header) or DJANGO_USER_BASES.search(header)
                     else "flask_sqlalchemy" if re.search(r"\b(?!models\.)\w+\.Model\b", header)
                     else next((fw[b] for b in bases[k] if fw.get(b)), None))
        for key in sorted(info_of):
            f, cls = key
            info = info_of[key]
            if key in modelish and not abstract[key] or table[key]:
                sf = idx.files[f]
                body = "\n".join(sf.lines[info["start"] - 1:info["end"]])
                t = re.search(r"__tablename__\s*=\s*['\"](\w+)['\"]", body) or re.search(r"db_table\s*=\s*['\"](\w+)['\"]", body) or re.search(r"['\"]collection['\"]\s*:\s*['\"](\w+)['\"]", body)
                kind = "mongodb" if re.search(r"Document\b", info["header"]) or any("Document" in info_of[b]["header"] for b in bases[key]) else "sql"
                self.models[cls] = (t.group(1) if t else self._default_table(cls, f, info["header"], body, fw.get(key), self.django_apps), f, info["start"], info["end"], kind, fw.get(key))
                self.model_defs[key] = self.models[cls]
                self._model_names.setdefault(cls, []).append(key)
        self.class_bases = bases
        changed = True
        while changed:
            changed = False
            for key in sorted(info_of):
                f, cls = key
                if cls in self.schemas:
                    continue             # one entry per class name: the first file wins (two files would otherwise swap forever)
                if cls in self.models and self.models[cls][1] == f or SCHEMA_BASES.search(info_of[key]["header"]) or any(b[1] in self.schemas for b in bases[key]):
                    info = info_of[key]
                    self.schemas[cls] = (f, info["start"], info["end"]); changed = True
        # schema classes that are configuration or plain typing (pydantic BaseSettings, TypedDict), not a parsed request body
        self.config_schemas = set()
        changed = True
        while changed:
            changed = False
            for key in sorted(info_of):
                cls = key[1]
                if cls in self.schemas and cls not in self.config_schemas and (
                        re.search(r"\b(BaseSettings|TypedDict)\b", info_of[key]["header"]) or any(b[1] in self.config_schemas for b in bases[key])):
                    self.config_schemas.add(cls); changed = True

    @staticmethod
    def _depth(key, bases, seen=()):
        if key in seen or len(seen) > 8:
            return 0
        return 1 + max((_Repo._depth(b, bases, seen + (key,)) for b in bases.get(key, [])), default=0)

    def _django_apps(self):
        """{dotted app module: app label} of the Django applications the repository defines: AppConfig subclasses
        (name, and label when set) and the dotted entries of *APPS lists in settings modules."""
        apps = {}
        for sf in self.files:
            if "AppConfig" not in sf.text:
                continue
            for cm in re.finditer(r"^class\s+\w+\([^)]*AppConfig[^)]*\):\n((?:[ \t]+.*\n|\n)*)", sf.text + "\n", re.M):
                nm = re.search(r"^[ \t]+name\s*(?::[^=\n]+)?=\s*['\"]([\w.]+)['\"]", cm.group(1), re.M)
                lb = re.search(r"^[ \t]+label\s*(?::[^=\n]+)?=\s*['\"](\w+)['\"]", cm.group(1), re.M)
                if nm:
                    apps[nm.group(1)] = lb.group(1) if lb else nm.group(1).split(".")[-1]
        for sf in self.files:
            if "INSTALLED_APPS" not in sf.text:
                continue
            for lm in re.finditer(r"^\w*APPS\s*(?::[^=\n]+)?\+?=\s*[\[(]", sf.text, re.M):
                body = _balanced(sf.text, lm.end() - 1, 6000) or ""
                for d in re.findall(r"^\s*['\"]([a-z_][\w.]*)['\"]", body, re.M):
                    if not re.search(r"\.apps\.\w*Config$|Config$", d):
                        apps.setdefault(d, d.split(".")[-1])
        return apps

    def _django_settings(self):
        """django_db_sessions: the sessions app and SessionMiddleware are installed and SESSION_ENGINE is the
        database backend (the default); django_auth_middleware; django_user_table: AUTH_USER_MODEL's table
        (auth_user when the auth app is installed and the model is not swapped)."""
        text = "\n".join(sf.text for sf in self.files if "INSTALLED_APPS" in sf.text or "MIDDLEWARE" in sf.text or "SESSION_ENGINE" in sf.text or "AUTH_USER_MODEL" in sf.text)
        text = self.settings_text = re.sub(r"#[^\n]*", "", text)
        engine = re.search(r"^\s*SESSION_ENGINE\s*=\s*['\"]([\w.]+)['\"]", text, re.M)
        db_engine = engine is None or engine.group(1).endswith((".db", ".cached_db"))
        self.django_db_sessions = db_engine and "'django.contrib.sessions'" in text.replace('"', "'") and "SessionMiddleware" in text
        self.django_auth_middleware = "django.contrib.auth.middleware.AuthenticationMiddleware" in text
        # directories that hold a Django project: the parent of each settings module's package
        self.django_project_dirs = sorted({os.path.dirname(re.sub(r"(?:^|/)settings$", "", os.path.dirname(sf.path))) for sf in self.files
                                           if re.search(r"^\s*(?:INSTALLED_APPS|ROOT_URLCONF)\s*(?::[^=\n]+)?\+?=", sf.text, re.M)})
        # DEBUG is off only when every assignment of it, at any indentation (`if ...: DEBUG = True` counts), says False
        # and no settings module that assigns it star-imports a module the repository does not hold (local_settings)
        debugs, unknown = set(), False
        for sf in self.files:
            code = re.sub(r"#[^\n]*", "", sf.text)
            found = [m.group(1) for m in re.finditer(r"^[ \t]*DEBUG\s*(?::[^=\n]+)?=\s*(.+?)\s*$", code, re.M)]
            if not found:
                continue
            debugs.update(found)
            for sm in re.finditer(r"^[ \t]*from\s+([\w.]+)\s+import\s+\*", code, re.M):
                if not self.idx._py_module(sf, sm.group(1)):
                    unknown = True
        self.django_debug_off = bool(debugs) and debugs == {"False"} and not unknown
        self.django_user_table = self.django_user_model = self.django_user_app = None
        um = re.search(r"^\s*AUTH_USER_MODEL\s*=\s*['\"](\w+)\.(\w+)['\"]", text, re.M)
        if um:
            self.django_user_table, self.django_user_model = f"{um.group(1)}_{um.group(2)}".lower(), um.group(2)
            self.django_user_app = um.group(1)
        elif "'django.contrib.auth'" in text.replace('"', "'"):
            self.django_user_table = "auth_user"

    # Admin registrations that installed applications make themselves (their admin.py), for the versions in use:
    # app module -> [(app_label, model_name, tables every page reads, extra tables of the delete pages, extra tables of the writes)]
    LIB_ADMIN = {
        "django_celery_beat": [("django_celery_beat", "periodictask", ["django_celery_beat_periodictask", "django_celery_beat_intervalschedule", "django_celery_beat_crontabschedule",
                                                                        "django_celery_beat_solarschedule", "django_celery_beat_clockedschedule", "django_celery_beat_periodictasks"], [], [])]
        + [("django_celery_beat", m, ["django_celery_beat_" + m], ["django_celery_beat_periodictask"], ["django_celery_beat_periodictasks"])
           for m in ("intervalschedule", "crontabschedule", "solarschedule", "clockedschedule")],
        "django_celery_results": [("django_celery_results", m, ["django_celery_results_" + m], [], []) for m in ("taskresult", "groupresult")],
        # django.contrib apps that register their models with admin.site
        "django.contrib.sites": [("sites", "site", ["django_site"], [], [])],
        "django.contrib.redirects": [("redirects", "redirect", ["django_redirect", "django_site"], [], [])],
        "django.contrib.flatpages": [("flatpages", "flatpage", ["django_flatpage", "django_flatpage_sites", "django_site"], [], [])],
        # rest_framework.authtoken: TokenAdmin on TokenProxy (DRF 3.12+; Token itself before), the table of API tokens
        "rest_framework.authtoken": [("authtoken", "tokenproxy", ["authtoken_token"], [], [])],
    }

    def _user_has_permissions(self):
        """Does the user model carry the PermissionsMixin many-to-many tables (groups, user_permissions)? True for
        auth.User; for a swapped model, when its class (or a repository base) derives from PermissionsMixin or
        AbstractUser; None when the class is not found."""
        if not self.django_user_model:
            return True
        if not self.django_user_key:
            return None
        seen, todo = set(), [self.django_user_key]
        while todo:
            key = todo.pop()
            if key in seen or key not in self.idx.classes.classes:
                continue
            seen.add(key)
            if re.search(r"\b(PermissionsMixin|AbstractUser)\b", self.idx.classes.classes[key]["header"]):
                return True
            todo += self.class_bases.get(key, [])
        return False

    def _model_relations(self):
        """(file, class) -> {"fk": [tables a ForeignKey/OneToOneField points to], "m2m": [auto-created join tables], "to": [model keys]}."""
        out = {}
        for key, (table, f, start, end, kind, fw) in self.model_defs.items():
            if fw != "django":
                continue
            body = "\n".join(self.idx.files[f].lines[start - 1:end])
            rel = out.setdefault(key, {"fk": [], "m2m": [], "to": []})
            for m in re.finditer(r"^[ \t]+(\w+)\s*=\s*(?:models\.)?(ForeignKey|OneToOneField|ManyToManyField)\(\s*([^,)]+)([^)]*)", body, re.M):
                tgt = m.group(3).strip().strip("'\"")
                if "AUTH_USER_MODEL" in tgt or "get_user_model" in tgt:
                    tkey, ttable = self.django_user_key, self.django_user_table
                else:
                    tkey = key if tgt == "self" else self.model_key(f, tgt)
                    ttable = self.model_defs[tkey][0] if tkey else None
                if m.group(2) == "ManyToManyField":
                    if "through" not in m.group(4):
                        rel["m2m"].append(f"{table}_{m.group(1).lower()}")
                elif ttable:
                    rel["fk"].append(ttable)
                    if tkey:
                        rel["to"].append(tkey)
            if key == self.django_user_key and self._user_has_permissions():
                rel["m2m"] += [f"{table}_groups", f"{table}_user_permissions"]
        return out

    def admin_sites(self):
        """{(file, variable): class name} of the AdminSite instances the repository builds: `x = AdminSite(...)` or an
        instance of a class that derives from AdminSite (in the repository, or a library class named *AdminSite)."""
        if getattr(self, "_admin_sites", None) is not None:
            return self._admin_sites
        site_classes = {"AdminSite"}
        changed = True
        while changed:
            changed = False
            for (f, cls), info in self.idx.classes.classes.items():
                sf = self.idx.files.get(f)
                if sf is None or sf.lang != "python" or cls in site_classes:
                    continue
                if any(b.split(".")[-1] in site_classes or b.split(".")[-1].endswith("AdminSite") for b, _g in info["bases"]):
                    site_classes.add(cls); changed = True
        out = {}
        for sf in self.files:
            if "Site" not in sf.text:
                continue
            for m in re.finditer(r"^(\w+)\s*(?::[^=\n]+)?=\s*(?:[\w.]+\.)?(\w+)\(", sf.text, re.M):
                if m.group(2) in site_classes or m.group(2).endswith("AdminSite"):
                    out[(sf.path, m.group(1))] = m.group(2)
        self._admin_sites = out
        return out

    def site_of(self, sf, expr):
        """The admin site an expression names in file sf: "default" for admin.site (django.contrib.admin.site), the
        (file, variable) key of a repository AdminSite instance, else None."""
        expr = (expr or "").strip()
        if expr == "admin.site" and sf.bindings.get("admin", "django.contrib:admin").startswith("django.contrib"):
            return "default"
        am = re.fullmatch(r"(\w+)\.site", expr)
        if am and sf.bindings.get(am.group(1), "").replace(":", ".") == "django.contrib.admin":
            return "default"                             # from django.contrib import admin as dj_admin
        if expr == "site" and sf.bindings.get("site", "").startswith("django.contrib.admin"):
            return "default"
        if not re.fullmatch(r"\w+", expr):
            return None
        sites = self.admin_sites()
        if (sf.path, expr) in sites:
            return (sf.path, expr)
        if expr in sf.bindings:
            tf, sym = self.idx.resolve_symbol(sf, sf.bindings[expr])
            if tf and (tf, sym or expr) in sites:
                return (tf, sym or expr)
        return None

    def admin_site_overrides(self, site):
        """Does the class of an admin site override the access check (has_permission / admin_view), or is it a
        library class the repository does not hold? True then: the staff-session control is only conditional.
        The default site's class is AdminSite unless an AdminConfig names another one (default_site)."""
        if site == "default":
            names = re.findall(r"^[ \t]+default_site\s*=\s*['\"]([\w.]+)['\"]", "\n".join(sf.text for sf in self.files if "default_site" in sf.text), re.M)
            if not names:
                return False
            cls_names = [n.split(".")[-1] for n in names]
        else:
            cls_names = [self.admin_sites().get(site, "AdminSite")]
        for cname in cls_names:
            if cname == "AdminSite":
                continue
            keys = ([self.resolve_base(site[0], cname)] if site != "default" else []) or self._class_by_name.get(cname, [])
            keys = [k for k in keys if k]
            if not keys:
                return True                              # a library AdminSite subclass: its check is unknown
            seen, todo = set(), list(keys)
            while todo:
                k = todo.pop()
                if k in seen or k not in self.idx.classes.classes:
                    continue
                seen.add(k)
                ci = self.idx.classes.classes[k]
                body = "\n".join(self.idx.files[k[0]].lines[ci["start"] - 1:ci["end"]])
                if re.search(r"^[ \t]+(?:async\s+)?def\s+(?:has_permission|admin_view)\b|^[ \t]+(?:has_permission|admin_view)\s*=", body, re.M):
                    return True
                for b, _g in ci["bases"]:
                    bn = b.split(".")[-1]
                    if bn == "AdminSite":
                        continue
                    nk = self.resolve_base(k[0], bn)
                    if nk:
                        todo.append(nk)
                    else:
                        return True                      # a library base between it and AdminSite
        return False

    def _admin_model_ref(self, sf, name, lib_names):
        """What a registered name stands for in file sf: ("lib", model name) for a model an installed application
        defines (django.contrib.auth.models.User, Group, ...), ("user",) for get_user_model(), a repository model
        key, or None."""
        name = name.strip()
        head = name.split(".")[0]
        spec = sf.bindings.get(head, "")
        if re.search(r"^\s*" + re.escape(name) + r"\s*=\s*(?:[\w.]+\.)?get_user_model\(\s*\)", sf.text, re.M) or name.endswith("get_user_model()"):
            return ("user",)
        last = name.split(".")[-1]
        if spec.startswith("django.contrib.auth") and last in ("User", "Group"):
            return ("lib", last.lower())
        tf = self.idx.resolve_symbol(sf, spec)[0] if spec else None
        if spec and not tf and last.lower() in lib_names:
            return ("lib", last.lower())                  # imported from an installed package
        return self.model_key(sf.path, name)

    def django_admin_models(self, site="default"):
        """[(app_label, model_name, read tables, delete-page tables, write tables, user admin?)] of the models
        registered with an admin site: register(...) / @admin.register(...) / unregister(...) in source order, so a
        model unregistered and registered again with another ModelAdmin stays. The default site starts with the
        auth app's Group (and User when AUTH_USER_MODEL is not swapped) and the models of installed applications
        with a known admin; another AdminSite has only what is registered on it. `user admin?` marks a UserAdmin,
        whose get_urls() adds the password page."""
        cache = getattr(self, "_admin_models", None)
        if cache is None:
            cache = self._admin_models = {}
        if site in cache:
            return cache[site]
        rels = self._model_relations()
        txt = self.settings_text.replace('"', "'")
        perm = ["auth_group", "auth_group_permissions", "auth_permission", "django_content_type"]
        lib = {}                                         # model name -> entry (for the default site)
        if site == "default":
            if "'django.contrib.auth'" in txt:
                has_perm = self._user_has_permissions()
                groups = ("auth_user_groups" if not self.django_user_model else f"{self.django_user_table}_groups" if has_perm is not False else None)
                lib["group"] = ("auth", "group", perm, [groups] if groups else [], [], False)
                if not self.django_user_model:
                    lib["user"] = ("auth", "user", ["auth_user", "auth_user_groups", "auth_user_user_permissions"] + perm, [], [], True)
            drf = _py_requirement(self.idx, "djangorestframework")
            for app, models in sorted(self.LIB_ADMIN.items()):
                if re.search(r"'" + re.escape(app) + r"(?:\.apps\.\w+)?'", txt):
                    for x in models:
                        if app == "rest_framework.authtoken" and drf and drf[1] is not None and drf[1] <= (3, 12, 0):     # TokenProxy arrived in DRF 3.12
                            x = (x[0], "token") + x[2:]
                        lib[x[1]] = tuple(x) + (False,)
        state = {("lib", k): None for k in lib}           # registered model -> admin class (None: the default one)
        for sf in self.files:
            if "register(" not in sf.text or "admin" not in sf.text.lower():
                continue
            text = re.sub(r"#[^\n]*", "", sf.text)
            bare = sf.bindings.get("register", "").startswith("django.contrib.admin")
            for m in re.finditer(r"(@(?:admin\.)?register|\b([\w.]+)\.(register|unregister))\(\s*(\[[^\]]*\]|\([^)]*\)|[^)]*)\)?(?:\s*\n\s*class\s+(\w+))?", text):
                deco = m.group(1).startswith("@")
                if m.group(1) == "@register" and not bare:
                    continue
                arg = m.group(4).strip()
                sm = re.search(r"\bsite\s*=\s*([\w.]+)", arg)
                target = (self.site_of(sf, sm.group(1)) if sm else "default") if deco else self.site_of(sf, m.group(2))
                if target != site:
                    continue                             # another AdminSite (or a router.register(...))
                if arg[:1] in "[(":                      # register([A, B], ...)
                    names = re.findall(r"[\w.]+", arg.strip("[]()"))
                elif deco:                               # @admin.register(A, B, site=...): every positional argument is a model
                    names = [x.strip() for x in arg.split(",") if x.strip() and "=" not in x]
                else:                                    # admin.site.register(A, AAdmin): the first one
                    names = re.findall(r"^\s*([\w.]+(?:\(\s*\))?)", arg)
                admin_cls = m.group(5) if deco else (re.findall(r",\s*([\w.]+)", arg)[:1] or [None])[0]
                for nm in names:
                    ref = self._admin_model_ref(sf, nm, lib)
                    if ref == ("user",):
                        ref = self.django_user_key if self.django_user_model else ("lib", "user")
                    if ref is None:
                        continue
                    if m.group(1).endswith("unregister"):
                        state.pop(ref, None)
                    else:
                        state.pop(ref, None)
                        state[ref] = (sf.path, admin_cls) if admin_cls else None
        referrers = {}
        for o, r in sorted(rels.items()):
            for t in r["to"]:
                if t != o:
                    referrers.setdefault(t, []).append(o)

        def cascade(key):                    # the delete confirmation collects related rows transitively
            seen, todo = [], list(referrers.get(key, ()))
            while todo:
                o = todo.pop(0)
                if o not in seen and o != key:
                    seen.append(o)
                    todo += referrers.get(o, [])
            return [self.model_defs[o][0] for o in seen]

        def admin_class(adm):
            if not adm:
                return None
            rf, admin_cls = adm
            key = self.resolve_base(rf, admin_cls.split(".")[-1])
            return key if key in self.idx.classes.classes else None

        def lib_user_admin(adm):             # register(CustomUser, UserAdmin) with django.contrib.auth.admin's UserAdmin
            if not adm:
                return False
            rf, admin_cls = adm
            sf_ = self.idx.files.get(rf)
            head, last = admin_cls.split(".")[0], admin_cls.split(".")[-1]
            spec = sf_.bindings.get(head, "") if sf_ is not None else ""
            return last == "UserAdmin" and spec.replace(":", ".").startswith("django.contrib.auth")

        def is_user_admin(key):
            seen, todo = set(), [key]
            while todo:
                k = todo.pop()
                if k in seen or k not in self.idx.classes.classes:
                    continue
                seen.add(k)
                for b, _g in self.idx.classes.classes[k]["bases"]:
                    if b.split(".")[-1] == "UserAdmin":
                        return True
                    nk = self.resolve_base(k[0], b.split(".")[-1])
                    if nk:
                        todo.append(nk)
            return False

        def inline_tables(key):              # ModelAdmin.inlines: each inline's model and the tables its form lists
            out_ = []
            ci = self.idx.classes.classes.get(key) if key else None
            body = "\n".join(self.idx.files[key[0]].lines[ci["start"] - 1:ci["end"]]) if ci else ""
            im = re.search(r"^[ \t]+inlines\s*=\s*[\[(]([^\])]*)", body, re.M)
            for inl in re.findall(r"\w+", im.group(1)) if im else ():
                ikey = self.resolve_base(key[0], inl)
                for ik in [ikey] if ikey else self._class_by_name.get(inl, []):
                    ib = "\n".join(self.idx.files[ik[0]].lines[self.idx.classes.classes[ik]["start"] - 1:self.idx.classes.classes[ik]["end"]])
                    mm = re.search(r"^[ \t]+model\s*=\s*([\w.]+)", ib, re.M)
                    mk = self.model_key(ik[0], mm.group(1)) if mm else None
                    if mk:
                        out_ += [self.model_defs[mk][0]] + rels.get(mk, {}).get("fk", [])
            return out_
        out = []
        for ref, adm in state.items():
            akey = admin_class(adm)
            if ref[0] == "lib":
                e = lib.get(ref[1])
                if e:
                    out.append(e[:5] + (e[5] or lib_user_admin(adm) or bool(akey and is_user_admin(akey)),))
                continue
            if ref not in self.model_defs or self.model_defs[ref][5] != "django":
                continue
            table = self.model_defs[ref][0]
            rel = rels.get(ref, {"fk": [], "m2m": [], "to": []})
            reads = list(dict.fromkeys([table] + rel["fk"] + inline_tables(akey)))
            out.append((self.model_app(ref), ref[1].lower(), reads, [t for t in dict.fromkeys(cascade(ref) + rel["m2m"]) if t not in reads], [],
                        lib_user_admin(adm) or bool(akey and is_user_admin(akey))))
        # the admin index lists the apps in label order; the auth app first as before
        cache[site] = out
        return out

    @staticmethod
    def _django_app_label(f, apps):
        """Label of the installed application that contains module file f (apps.get_containing_app_config):
        the longest application module that is a prefix of the module path."""
        mod = "." + f[:-3].replace("/", ".") + "."
        best = max((a for a in apps if "." + a + "." in mod), key=len, default=None)
        return apps[best] if best else None

    @staticmethod
    def _default_table(cls, f, header, body, framework, apps=None):
        """The table name the ORM derives when the model names none."""
        if re.search(r"\btable\s*=\s*True\b", header):
            return cls.lower()                                   # SQLModel
        if framework == "django":
            m = re.search(r"\bapp_label\s*=\s*['\"](\w+)['\"]", body)
            d = f.split("/")
            app = m.group(1) if m else (_Repo._django_app_label(f, apps or {}) or (d[-3] if len(d) >= 3 and d[-2] == "models" else (d[-2] if len(d) >= 2 else "")))
            return f"{app}_{cls.lower()}" if app else cls.lower()  # Django: <app_label>_<modelname>
        if framework == "flask_sqlalchemy":
            return re.sub(r"((?<=[a-z0-9])[A-Z]|(?!^)[A-Z](?=[a-z]))", r"_\1", cls).lower().lstrip("_")   # Flask-SQLAlchemy 3
        return cls

    def _engine(self):
        """SQL engine from connection-string literals in configuration code, else 'sql'."""
        hits = set()
        for sf in self.files:
            for m in re.finditer(r"['\"]((?:postgres(?:ql)?|mysql|mariadb|sqlite|mssql|oracle)(?:\+\w+)?)://", sf.text):
                hits |= {t for k, t in DB_URL_TECH if m.group(1).startswith(k)}
            for m in re.finditer(r"django\.db\.backends\.(\w+)", sf.text):
                hits |= {t for k, t in DB_URL_TECH if m.group(1).startswith(k)}
            if re.search(r"PostgresDsn|postgresql\+psycopg|asyncpg", sf.text):
                hits.add("postgres")
        hits.discard("sql")
        if len(hits) > 1 and "sqlite" in hits:
            hits.discard("sqlite")    # sqlite is the usual local fallback next to the production engine
        if len(hits) == 1:
            return sorted(hits)[0]
        return (manifest_engine(self.idx) or "sql") if not hits else "sql"

    def dep_kinds(self, file, expr, seen=None, depth=0):
        """Blocking control kinds a FastAPI dependency enforces through its own dependency chain.
        FastAPI resolves sub-dependencies on every request, so `Depends(load_account)` authenticates
        when load_account (or anything it depends on) declares Depends(get_current_user),
        Security(...), or a fastapi.security scheme instance."""
        seen = set() if seen is None else seen
        sf = self.idx.files.get(file)
        head, name = expr.split(".")[0], expr.split(".")[-1]
        if sf is None or depth > 6 or is_optional_control(name):
            return set()
        if head in sf.bindings:
            tfile, sym = self.idx.resolve_symbol(sf, sf.bindings[head])
            sym = name if ("." in expr or not sym) else sym
        else:
            tfile, sym = file, name
        if not tfile or (tfile, sym) in seen:
            return set()
        seen.add((tfile, sym))
        if (tfile, sym) in self.schemes:
            return {"authn"} if self.schemes[(tfile, sym)] else set()
        params = self.fn_params.get((tfile, sym))
        if params is None:
            return set()
        deps = [(tfile, d, sc) for d, sc in _deps_in(params)]
        deps += [(afile, depfn, self.alias_scopes.get(a)) for a, (depfn, _t, afile) in sorted(self.dep_alias.items())
                 if depfn and re.search(r":\s*" + re.escape(a) + r"\b", params)]
        out = set()
        for dfile, depfn, scopes in deps:
            k = None if getattr(depfn, "optional", False) else classify_control(depfn.split(".")[-1])
            if getattr(depfn, "optional", False):
                continue                 # and whatever it depends on in turn is optional with it
            if k in BLOCKING_KINDS:
                out.add(k)
            else:
                out |= self.dep_kinds(dfile, depfn, seen, depth + 1)
            if scopes:
                out.add("authz")
        return out

    def const(self, expr):
        """Resolve a prefix expression: literal, NAME, or obj.NAME (one level, unique constants only)."""
        v = _lit(expr)
        if v is not None:
            return v
        name = (expr or "").strip().split(".")[-1]
        if name in self.constants:
            return self.constants[name]
        return self.fields.get(name) if "." in (expr or "") and re.fullmatch(r"[\w.]+", expr.strip()) else None


def run(idx, facts):
    repo = _Repo(idx)
    if not repo.files:
        return
    for tgt, line, cls in repo.drf_auth:
        facts.add("route_hook", DET, _ev(tgt, line), file=tgt.path, ref=f"{cls}.authenticate", scope="use")
    # aiosql / PugSQL: queries = aiosql.from_path("sql", ..); queries.get_user(conn) runs the statement named get_user
    # Each loader only sees the file or directory it was given; a directory's subdirectories are namespaces
    # (queries.users.get_user). A name that stays ambiguous names no table.
    # A loader is the variable of the module that builds it: a call site uses its own module's loader or the one it
    # imports; a path built from __file__ is resolved against the loader module's directory.
    loaders, by_var = {}, {}
    for sf in repo.files:
        for m in re.finditer(r"\b(\w+)\s*=\s*(?:aiosql\.from_(path|str)|pugsql\.module)\(", sf.text):
            arg = _balanced(sf.text, m.end() - 1)[1:]
            scope = (_named_sql_scope(arg), _named_sql_anchor(sf.path, arg)) if m.group(2) != "str" else (None, None)
            loaders.setdefault((sf.path, m.group(1)), set()).add(scope)
            by_var.setdefault(m.group(1), set()).add(scope)
    if loaders:
        named = named_sql_queries(idx.root)
        call_rx = re.compile(r"\b(" + "|".join(map(re.escape, sorted(by_var))) + r")((?:\.\w+)*?)\.(\w+)\(")
        for sf in repo.files:
            for m in call_rx.finditer(sf.text) if named else ():
                if m.group(3) not in named:
                    continue
                ns = [x for x in m.group(2).split(".") if x]
                var = m.group(1)
                scopes = loaders.get((sf.path, var))
                if scopes is None and var in sf.bindings:
                    tf, sym = idx.resolve_symbol(sf, sf.bindings[var])
                    scopes = loaders.get((tf, sym or var)) if tf else None
                if scopes is None:
                    scopes = by_var[var]
                cands = [q for q in named[m.group(3)] if any(_in_named_sql_scope(q[0], scope, ns, full) for scope, full in scopes)]
                found = {tuple(sql_tables(q[2])) for q in cands}
                if len(found) != 1:
                    continue
                ln = sf.line_of_offset(m.start())
                for table, op in found.pop():
                    facts.add("store_access", DET, _ev(sf, ln), file=sf.path, technology=repo.tech, operation=op if op in ("read", "write") else "read", logical_name=table, method="named sql")
    # a DRF view's serializer_class reads (and saves) the serializer's model and those of its nested serializers
    for sf in repo.files:
        for sm in re.finditer(r"^[ \t]+serializer_class\s*=\s*(\w+)", sf.text, re.M):
            # serializer.save() in this view runs create() or update() of the serializer the variable holds
            end = re.search(r"^\S", sf.text[sm.end():], re.M)
            body_end = sm.end() + end.start() if end else len(sf.text)
            for sv in re.finditer(r"\b(\w+)\.save\(", sf.text[sm.end():body_end]):
                at = sm.end() + sv.start()
                fn_start = max(sf.text.rfind("\n    def ", 0, at), sf.text.rfind("\n    async def ", 0, at), sm.end())
                made = None
                for made in re.finditer(r"\b" + sv.group(1) + r"\s*=\s*([\w.]+)\(\s*([^\n]*)", sf.text[fn_start:at]):
                    pass
                if not made:
                    continue
                cname = sm.group(1) if made.group(1) in ("self.serializer_class", "self.get_serializer") else made.group(1)
                if not re.fullmatch(r"\w+", cname):
                    continue
                cands = sorted(p2 for p2, f2 in idx.files.items() if p2.endswith(".py") and re.search(r"^class\s+" + cname + r"\b", f2.text, re.M))
                if not cands:
                    continue
                here = os.path.dirname(sf.path)
                tpath = next((c for c in cands if os.path.dirname(c) == here), cands[0])
                cm = re.search(r"^class\s+" + cname + r"\b.*?(?=^\S|\Z)", idx.files[tpath].text, re.M | re.S)
                first = made.group(2).strip()
                want = "create" if (not first or first.startswith(("data=", ")", "context=", "many="))) else "update"   # X(instance, data=..) updates
                if cm and re.search(r"^[ \t]+def\s+" + want + r"\(", cm.group(0), re.M):
                    ln = sf.line_of_offset(at)
                    facts.add("call_edge", DET, _ev(sf, ln), file=sf.path, line=ln, target_file=tpath, target_symbol=f"{cname}.{want}")
            todo, seen, mods = [sm.group(1)], set(), []
            while todo:
                n = todo.pop()
                if n in seen or n not in repo.serializers:
                    continue
                seen.add(n)
                mods += [m for m in repo.serializers[n][0] if m not in mods]
                todo += repo.serializers[n][1]
            view = repo.models_view(sf.path)
            for m in mods:
                if m in view:
                    facts.add("store_access", DET, _ev(sf, sf.line_of_offset(sm.start())), file=sf.path, technology=repo.tech if view[m][4] == "sql" else "mongodb",
                              operation="read", logical_name=view[m][0], method="serializer")
    # SQLAlchemy Core tables (Table("name", metadata, ...)): tables of their own, e.g. many-to-many association tables
    for tname, (f, line) in sorted(orm_info(repo).table_lines.items()):
        facts.add("store_access", DET, _ev(idx.files[f], line), file=f, technology=repo.tech, operation="model_definition", logical_name=tname)
    # ORM models and schema classes once, repo-wide
    for (f, cls), (logical, _f, start, end, kind, _fw) in sorted(repo.model_defs.items()):
        sf = idx.files[f]
        facts.add("store_access", DET, _ev(sf, start), file=f, technology=repo.tech if kind == "sql" else "mongodb", operation="model_definition", logical_name=logical)
        body = "\n".join(sf.lines[start - 1:end])
        # SQLModel Relationship(cascade_delete=True) / SQLAlchemy relationship(cascade="all, delete"): deleting a row deletes the related rows
        for rm in re.finditer(r"(\w+)\s*(?::\s*([^=\n]+))?=\s*(?:Relationship|relationship)\(((?:[^()]|\([^()]*\))*)\)", body):
            if not re.search(r"cascade_delete\s*=\s*True|cascade\s*=\s*['\"][^'\"]*(?:delete|all)", rm.group(3)):
                continue
            names = re.findall(r"[A-Z]\w*", (rm.group(2) or "") + " " + " ".join(re.findall(r"^\s*['\"](\w+)['\"]", rm.group(3))))
            for tgt in names:
                if tgt in repo.models and tgt != cls:
                    facts.add("store_relation", DET, _ev(sf, start + body[:rm.start()].count("\n")), file=f, source=logical, target=repo.models[tgt][0], load="cascade_delete")
                    break
    def own_fields(f, start, end):
        fields = []
        for line in idx.files[f].lines[start:end]:
            m = re.match(r"^\s{2,8}(\w+)\s*(?::\s*([^=#]+?))?\s*(?:=\s*(.+))?$", line)
            if not m or m.group(1).startswith("_") or m.group(1) in ("class", "def", "return", "pass", "model_config", "objects", "query", "metadata") or (m.group(2) is None and m.group(3) is None):
                continue
            if m.group(2) is None and not re.search(r"(Column|Field|relationship|models\.\w+|sa\.\w+|so\.\w+|mapped_column)\(", m.group(3) or ""):
                continue
            if "relationship(" in (m.group(3) or "") or "Relationship(" in (m.group(3) or ""):
                continue
            fields.append({"name": m.group(1), "type": (m.group(2) or (m.group(3) or "").split("(")[0]).strip()[:30]})
        return fields

    def all_fields(key, seen):
        """Fields declared on the class and on its repository base classes (SQLModel bases, mixins,
        abstract models, pydantic bases); a redefinition in the subclass wins."""
        if key in seen or len(seen) > 10 or key not in idx.classes.classes:
            return []
        seen = seen | {key}
        info = idx.classes.classes[key]
        out = {}
        for b in reversed(repo.class_bases.get(key, [])):
            for fld in all_fields(b, seen):
                out[fld["name"]] = fld
        for fld in own_fields(key[0], info["start"], info["end"]):
            out.pop(fld["name"], None)
            out[fld["name"]] = fld
        return list(out.values())

    for cls, (f, start, end) in sorted(repo.schemas.items()):
        sf = idx.files[f]
        fields = all_fields((f, cls), frozenset())
        if fields:
            mdef = repo.model_defs.get((f, cls)) or repo.models.get(cls)
            name = mdef[0] if mdef else cls
            facts.add("schema", DET, _ev(sf, start, end), file=f, name=name, fields=fields, schema_kind="model" if mdef else "validation", class_name=cls)
            if re.search(r"BaseSettings", idx.classes.classes[(f, cls)]["header"]):
                for fld in fields:
                    if is_secret_name(fld["name"]):
                        facts.add("config_value", DET, _ev(sf, start), file=f, name=fld["name"], data_class="secret")
    # client objects created in one module and imported by another (from app.clients import r)
    repo.client_aliases = {}
    for _round in (0, 1):
        for sf in repo.files:
            pf = _PyFile(idx, sf, facts, repo)
            bound = set(pf.local_store) | set(pf.local_sdk)
            pf._aliases()
            for nm, t in pf.local_store.items():
                if nm not in bound and "." not in nm:
                    repo.client_aliases[(sf.path, nm)] = ("store", t, (pf.mongo_level[nm], pf.mongo_coll.get(nm)) if nm in pf.mongo_level else None)
            for nm, pkg in pf.local_sdk.items():
                if nm not in bound and "." not in nm:
                    repo.client_aliases[(sf.path, nm)] = ("sdk", pkg, pf.sdk_service.get(nm))
    for sf in repo.files:
        _PyFile(idx, sf, facts, repo).run()
    _celery_backend(repo, facts)


CELERY_BROKER_TECH = {"amqp": "rabbitmq", "amqps": "rabbitmq", "pyamqp": "rabbitmq", "librabbitmq": "rabbitmq", "redis": "redis", "rediss": "redis", "sqs": "sqs"}


def _celery_config(repo):
    """(broker technology, default queue, result-backend table or None) of the Celery application, else None.
    The broker URL comes from broker_url / CELERY_BROKER_URL (config_from_object(namespace="CELERY")) or
    Celery(broker=...), a literal or the default of an environment lookup; the queue is task_default_queue
    ("celery" unless set). result_backend "django-db" (django-celery-results) stores results in
    django_celery_results_taskresult."""
    if getattr(repo, "_celery", 0) != 0:
        return repo._celery
    repo._celery = None
    texts = [re.sub(r"#[^\n]*", "", sf.text) for sf in repo.files]
    if not any(re.search(r"\bCelery\(", t) for t in texts):
        return None
    tech = None
    for t in texts:
        for m in re.finditer(r"(?:^[ \t]*(?:CELERY_BROKER_URL|BROKER_URL|broker_url)\s*(?::[^=\n]+)?=|\bCelery\([^)]*?\bbroker\s*=|\.conf\.broker_url\s*=)([^\n]*)", t, re.M):
            um = re.search(r"['\"](\w+)://", m.group(1))
            if um and um.group(1) in CELERY_BROKER_TECH:
                tech = tech or CELERY_BROKER_TECH[um.group(1)]
    if tech is None:
        return None
    queue = next((m.group(1) for t in texts for m in re.finditer(r"(?:CELERY_TASK_DEFAULT_QUEUE|task_default_queue)\s*(?::[^=\n]+)?=\s*['\"]([\w.:-]+)['\"]", t)), "celery")
    backend = any(re.search(r"(?:CELERY_RESULT_BACKEND|result_backend)\s*(?::[^=\n]+)?=\s*['\"]django-db['\"]", t) for t in texts)
    repo._celery = (tech, queue, "django_celery_results_taskresult" if backend else None)
    # task routing: @app.task(queue="q") and task_routes {"pkg.tasks.name" | "pkg.*": {"queue": "q"}} send a task's
    # messages to its own queue instead of the default one
    routes = {}
    for t in texts:
        rm = re.search(r"(?:CELERY_TASK_ROUTES|task_routes)\s*(?::[^=\n]+)?=\s*\{", t)
        body = _balanced(t, rm.end() - 1, 20000) if rm else ""
        for km in re.finditer(r"['\"]([\w.*]+)['\"]\s*:\s*\{\s*['\"]queue['\"]\s*:\s*['\"]([\w.:-]+)['\"]", body or ""):
            routes[km.group(1)] = km.group(2)
    repo._celery_routes = {}          # (task file, function name) -> queue of a routed task
    repo._celery_route_patterns = routes
    repo._celery_task_names = {}      # task name (name= or module.function) -> (task file, function name)
    for sf in repo.files:
        mod = sf.path[:-3].replace("/", ".")
        for m in re.finditer(r"^[ \t]*@(?:\w+\.)?(?:shared_task|task)\b(\([^)]*\))?[^\n]*\n(?:[ \t]*@[^\n]*\n)*[ \t]*(?:async[ \t]+)?def[ \t]+(\w+)", re.sub(r"#[^\n]*", "", sf.text), re.M):
            args, name = m.group(1) or "", m.group(2)
            qm = re.search(r"\bqueue\s*=\s*['\"]([\w.:-]+)['\"]", args)
            nm = re.search(r"\bname\s*=\s*['\"]([\w.:-]+)['\"]", args)
            full = nm.group(1) if nm else f"{mod}.{name}"
            repo._celery_task_names[full] = (sf.path, name)
            q = qm.group(1) if qm else _celery_route(routes, full)
            if q:
                repo._celery_routes[(sf.path, name)] = q
    return repo._celery


def _celery_route(routes, full):
    """Queue task_routes gives a task name: an exact key, else the first glob that matches (the module path may sit
    under a source directory)."""
    if full in routes:
        return routes[full]
    return next((q for k, q in routes.items() if fnmatch.fnmatchcase(full, k) or fnmatch.fnmatchcase(full, "*." + k)), None)


def _celery_backend(repo, facts):
    """The broker queue the tasks are consumed from is a store; with a database result backend every task run
    writes its result row."""
    cfg = _celery_config(repo)
    if not cfg:
        return
    app = next(((sf, m) for sf in repo.files for m in [re.search(r"\bCelery\(", re.sub(r"#[^\n]*", lambda c: " " * len(c.group(0)), sf.text))] if m), None)
    if app:
        for q in dict.fromkeys([cfg[1]] + sorted(set(repo._celery_routes.values()))):
            facts.add("store_access", DET, _ev(app[0], app[0].line_of_offset(app[1].start())), file=app[0].path, technology=cfg[0], operation="model_definition", logical_name=q)
    if not cfg[2]:
        return
    # ignore_result=True on the task (or task_ignore_result = True for all of them) stores no result; a value that is
    # not a literal keeps the write
    ignore_all = any(re.search(r"(?:CELERY_TASK_IGNORE_RESULT|\btask_ignore_result)\s*(?::[^=\n]+)?=\s*True\b", re.sub(r"#[^\n]*", "", sf.text)) for sf in repo.files)
    for ep in list(facts.by_kind("entry_point")):
        if ep["method"] == "TASK" and ep["detector"] == DET and ep["file"] in repo.idx.files:
            ev0 = ep["evidence"][0]
            deco = "\n".join(repo.idx.files[ep["file"]].lines[ev0["start_line"] - 1:ev0.get("end_line") or ev0["start_line"]])
            own = re.search(r"\bignore_result\s*=\s*(True|False)\b", deco)
            if (own.group(1) == "True") if own else ignore_all:
                continue
            facts.add("store_access", DET, _ev(repo.idx.files[ep["file"]], ep["evidence"][0]["start_line"]), file=ep["file"],
                      technology=repo.tech, operation="write", logical_name=cfg[2], method="celery result backend", entry_fact=ep["id"])


class _PyFile:
    def __init__(self, idx, sf, facts, repo):
        self.idx, self.sf, self.facts, self.repo = idx, sf, facts, repo
        self.models = repo.models_view(sf.path)   # model classes by name as this file sees them (its imports)
        self.specs = {v.split(":")[0] for v in sf.bindings.values()} | {s for s, _, _ in sf.imports}
        self.local_store = {}
        self.mongo_level = {}   # mongodb alias -> 0 client, 1 database, 2 collection
        self.mongo_coll = {}    # mongodb collection alias -> collection name (or None)
        for nm, spec in sf.bindings.items():
            base = spec.split(":")[0]
            for s, t in STORE_PKGS.items():
                if base == s or base.startswith(s + "."):
                    self.local_store[nm] = t
        self.local_sdk = {nm: s for nm, spec in sf.bindings.items() for s in SDK_PKGS if spec.split(":")[0] == s or spec.split(":")[0].startswith(s + ".")}
        self.local_http = {nm for nm, spec in sf.bindings.items() if spec.split(":")[0] in HTTP_CLIENT_PKGS}
        self.http_base = {}
        self.sdk_service = {}   # local -> "AWS SES" for boto3.client("ses") aliases
        aliases = getattr(repo, "client_aliases", {})
        for nm, spec in sorted(sf.bindings.items()):        # client objects created in another module of the repository
            if nm in self.local_store or nm in self.local_sdk or not aliases:
                continue
            f, sym = idx.resolve_symbol(sf, spec)
            targets = [(nm, aliases.get((f, sym)))] if sym else [(nm + "." + a, v) for (af, a), v in sorted(aliases.items()) if af == f]
            for local, hit in targets:
                if hit and hit[0] == "store":
                    self.local_store[local] = hit[1]
                    if hit[2] is not None:
                        self.mongo_level[local], self.mongo_coll[local] = hit[2]
                elif hit:
                    self.local_sdk[local] = hit[1]
                    if hit[2]:
                        self.sdk_service[local] = hit[2]
        self.routers = {}       # local -> True (declared in this file)
        self.env_of_var = {}
        self.func_cache = {}
        self.session_cache = {}

    def ev(self, node, end=None):
        return _ev(self.sf, self.sf.line(node), end)

    def store_techs(self):
        return sorted({t for s, t in STORE_PKGS.items() if any(x == s or x.startswith(s + ".") for x in self.specs)})

    def router_key(self, local):
        """(router_file, router_local) for a name used as `@local.route(...)`."""
        if local in self.routers:
            return self.sf.path, local
        if local in self.sf.bindings:
            f, sym = self.idx.resolve_symbol(self.sf, self.sf.bindings[local])
            if f:
                return f, sym or local
        return self.sf.path, local

    # ------------------------------------------------------------------ driver
    def _fn_named(self, name, near=None):
        """The function definition called `name` visible from `near`: defined in an enclosing function
        body first, then at module level; methods are never picked by a bare name. Else None."""
        if not hasattr(self, "_fn_index"):
            self._fn_index = {}
            for n in walk(self.sf.tree.root_node):
                if n.type == "function_definition" and n.child_by_field_name("name") is not None:
                    owner = n.parent.parent if n.parent is not None and n.parent.type == "decorated_definition" else n.parent
                    while owner is not None and owner.type not in ("function_definition", "class_definition", "module"):
                        owner = owner.parent
                    self._fn_index.setdefault(self.sf.node_text(n.child_by_field_name("name")), []).append((owner, n))
        cands = [(o, n) for o, n in self._fn_index.get(name, []) if o is not None and o.type != "class_definition"]
        scope = near.parent if near is not None else None
        while scope is not None:
            if scope.type in ("function_definition", "module"):
                hit = next((n for o, n in cands if o.id == scope.id), None)
                if hit is not None:
                    return hit
            scope = scope.parent
        return next((n for o, n in cands if o.type == "module"), None)

    def _hook_in_repo(self, name):
        """(detector for the defining file, function node) of an imported hook function, else None."""
        head = name.split(".")[0]
        if head not in self.sf.bindings:
            return None
        f, sym = self.idx.resolve_symbol(self.sf, self.sf.bindings[head])
        if not f or f not in self.idx.files or self.idx.files[f].lang != "python" or self.idx.files[f].tree is None:
            return None
        other = _PyFile(self.idx, self.idx.files[f], self.facts, self.repo)
        h = other._fn_named(sym or name.split(".")[-1] if "." not in name else name.split(".")[-1])
        return (other, h) if h is not None else None

    def _deco_text(self, d):
        """Decorator expression text; tree-sitter keeps a trailing `# comment` inside the decorator node."""
        expr = next((c for c in d.named_children if c.type != "comment"), None)
        return self.sf.node_text(expr).strip() if expr is not None else self.sf.node_text(d)[1:].strip()

    def _decorators_of(self, fn):
        p = fn.parent
        if p is None or p.type != "decorated_definition":
            return []
        out = []
        for d in (c for c in p.children if c.type == "decorator"):
            dt = self._deco_text(d)
            name = dt.split("(")[0].strip()
            out.append((name, dt[len(name):].strip()[1:-1] if "(" in dt else ""))
        return out

    def _hook_guard(self, fn, decos, depth=0):
        """(control kind, conditional) a Flask request hook enforces on every request it sees, else (None, False).
        Evidence, in order: an auth decorator applied before registration; an enforcing call
        (verify_jwt_in_request(), check_auth()); a denial (abort(401/403), `..., 401`, raise Unauthorized,
        login redirect) guarded by a negated identity test; one level of delegation to a local helper.
        A hook that tests request.endpoint / request.path exempts some routes: the control is conditional."""
        sf = self.sf
        for name, args in decos:
            k = classify_control(name.split(".")[-1], args)
            if k in BLOCKING_KINDS:
                return k, False
        body = fn.child_by_field_name("body")
        if body is None:
            return None, False
        code = sf.node_text(body)
        for n in walk(body):        # drop comments and docstrings: prose is not evidence
            if n.type == "comment" or (n.type == "expression_statement" and len(n.named_children) == 1 and n.named_children[0].type == "string"):
                code = code.replace(sf.node_text(n), " ")
        conditional = bool(_HOOK_EXEMPT.search(code))
        fname = sf.node_text(fn.child_by_field_name("name"))
        if re.search(r"csrf|xsrf", fname + " " + code, re.I):
            return ("csrf" if any(_HOOK_DENY.search(sf.node_text(n)) for n in walk(body) if n.type == "call") else None), conditional
        helpers = []
        for n in walk(body):
            if n.type == "call" and n.child_by_field_name("function") is not None:
                callee = sf.node_text(n.child_by_field_name("function")).split(".")[-1]
                cargs = sf.node_text(n.child_by_field_name("arguments")) if n.child_by_field_name("arguments") is not None else ""
                if re.search(r"\boptional\s*=\s*True\b", cargs):
                    continue                           # verify_jwt_in_request(optional=True) lets anonymous requests through
                k = classify_control(callee, cargs.strip("()"))
                if k in BLOCKING_KINDS and _HOOK_ENFORCER.search(callee):
                    return k, conditional
                helpers.append((sf.node_text(n.child_by_field_name("function")), n))
            if n.type not in ("call", "raise_statement", "return_statement"):
                continue
            text = sf.node_text(n)
            deny, redirect = bool(_HOOK_DENY.search(text)), bool(_HOOK_REDIRECT.search(text))
            if not (deny or redirect):
                continue
            guards, in_except, p = [], False, n.parent
            while p is not None and p.id != fn.id:
                if p.type in ("if_statement", "elif_clause") and p.child_by_field_name("condition") is not None:
                    guards.append(sf.node_text(p.child_by_field_name("condition")))
                elif p.type == "except_clause" and p.parent is not None:
                    in_except = in_except or bool(_HOOK_IDENT.search(sf.node_text(p.parent)))
                p = p.parent
            if any("is_authenticated" in g and not re.search(r"\bnot\s+[\w.()]*is_authenticated", g) for g in guards):
                continue                               # applies to signed-in callers only: not an authentication gate
            if in_except or any(_HOOK_IDENT.search(g) and _HOOK_NEG.search(g) for g in guards) or (deny and not guards and _HOOK_IDENT.search(code)):
                return "authn", conditional
        if depth < 1:
            seen = set()
            for callee, node in helpers:
                if callee in seen:
                    continue
                seen.add(callee)
                h = self._fn_named(callee, node) if "." not in callee else None
                det, h = (self, h) if h is not None else (self._hook_in_repo(callee) or (None, None))
                if h is not None and not (det is self and h.id == fn.id):
                    k, c = det._hook_guard(h, det._decorators_of(h), depth + 1)
                    if k in BLOCKING_KINDS:
                        return k, conditional or c
        return None, False

    def _hook_control(self, node, router_expr, app_wide, hook_name, kind, conditional):
        """before_request guards every route of that router (and of the routers mounted on it);
        before_app_request guards the whole application."""
        sf = self.sf
        attrs = dict(file=sf.path, control_kind=kind, name=f"before_request:{hook_name}"[:60])
        if conditional:
            attrs["conditional"] = True
        if app_wide:
            self.facts.add("control", DET, self.ev(node), scope="service", **attrs)
        else:
            rf, rl = self.router_key(router_expr.split(".")[-1])
            self.facts.add("control", DET, self.ev(node), scope="router", router=rl, router_file=rf, ordered=False, **attrs)

    def run(self):
        sf, facts = self.sf, self.facts
        for spec, line, names in sf.imports:
            base = spec.split(":")[0]
            hit = next(((s, t) for s, t in sorted(STORE_PKGS.items(), key=lambda kv: -len(kv[0])) if base == s or base.startswith(s + ".")), None)
            if hit and hit[1] != "sql":
                facts.add("store_access", DET, _ev(sf, line), file=sf.path, technology=hit[1], operation="client_init", package=hit[0])
            sdk = next((s for s in sorted(SDK_PKGS, key=len, reverse=True) if base == s or base.startswith(s + ".")), None)
            if sdk in ("boto3", "botocore") and re.search(r"\b(?:boto3|session)\.(?:client|resource)\(\s*(?:service_name\s*=\s*)?['\"][\w-]+['\"]", sf.text):
                sdk = None          # the named clients built here (AWS SES, S3, ...) stand for the package; a generic "AWS SDK" would duplicate them
            if sdk:
                name, host, kind = SDK_PKGS[sdk]
                facts.add("outbound_call", DET, _ev(sf, line), file=sf.path, protocol="smtp" if "SMTP" in name else "https", operation="sdk_import", sdk_service=name, host=host, entity_kind=kind, package=sdk)
        self._assignments()
        self._decorated()
        self._request_fields()
        self._django_urls()
        self._django_session()
        for n in walk(sf.tree.root_node):
            if n.type == "call":
                self._call(n)
        OrmWalker(self).run()          # SQLAlchemy navigation: relationships, Core tables, query variables, loaders, dumps

    OTHER_WEB_FRAMEWORKS = ("fastapi", "starlette", "flask", "quart", "aiohttp", "sanic", "litestar", "tornado", "falcon", "bottle", "pyramid")

    def _in_django_project(self):
        """Does this file run in the Django project (its request is Django's HttpRequest)? A module that imports
        another web framework does not; one that imports django / rest_framework does; otherwise it must lie in an
        installed application's package or under the directory that holds the settings module's package."""
        specs = {x.split(":")[0].split(".")[0] for x in self.specs}
        if specs & set(self.OTHER_WEB_FRAMEWORKS):
            return False
        if specs & {"django", "rest_framework"}:
            return True
        if _Repo._django_app_label(self.sf.path, self.repo.django_apps):
            return True
        roots = self.repo.django_project_dirs
        return not roots or any(r == "" or self.sf.path.startswith(r + "/") for r in roots)

    SESSION_WRITES = ("pop", "flush", "cycle_key", "set_expiry", "clear", "update", "setdefault", "create", "save", "delete")

    def _django_session(self):
        """Django's database session backend (django.contrib.sessions with SessionMiddleware and the default
        SESSION_ENGINE) stores request.session in django_session. request.session use, login()/logout(), and
        request.user (AuthenticationMiddleware loads the user named by the session) are accesses to it; login()
        and request.user also touch the AUTH_USER_MODEL table."""
        sf, repo = self.sf, self.repo
        if not repo.django_db_sessions or "request" not in sf.text or not self._in_django_project():
            return
        user_table = repo.django_user_table
        for n in walk(sf.tree.root_node):
            if n.type == "attribute" and re.fullmatch(r"(?:self\.)?request\.(session|user)", sf.node_text(n)):
                p = n.parent
                if p is not None and p.type == "attribute" and re.fullmatch(r"(?:self\.)?request", sf.node_text(n)):
                    continue
                what = sf.node_text(n).rsplit(".", 1)[1]
                if p is not None and p.type == "assignment" and p.child_by_field_name("left") == n:
                    continue                     # request.user = ... sets the attribute, it loads nothing
                if what == "user":
                    drf = self._drf_authenticators(n)
                    if drf is not None:          # a DRF Request: its authenticators resolve request.user
                        if any("Session" in a for a in drf):
                            self._emit_store(n, repo.tech, "read", "django_session", "request.user")
                        if user_table and drf:
                            self._emit_store(n, repo.tech, "read", user_table, "request.user")
                    elif repo.django_auth_middleware:
                        self._emit_store(n, repo.tech, "read", "django_session", "request.user")
                        if user_table:
                            self._emit_store(n, repo.tech, "read", user_table, "request.user")
                    continue
                write = False
                if p is not None and p.type == "subscript":
                    gp = p.parent
                    write = gp is not None and (gp.type == "assignment" and gp.child_by_field_name("left") == p or gp.type == "delete_statement" or gp.type == "augmented_assignment")
                elif p is not None and p.type == "attribute":
                    write = sf.node_text(p).rsplit(".", 1)[1] in self.SESSION_WRITES
                elif p is not None and p.type == "delete_statement":
                    write = True
                self._emit_store(n, repo.tech, "write" if write else "read", "django_session", "request.session")
            elif n.type == "call":
                fn = n.child_by_field_name("function")
                name = sf.node_text(fn) if fn is not None else ""
                base = name.split(".")[-1]
                if base not in ("login", "logout") or not (sf.bindings.get(name, "").startswith("django.contrib.auth") or name in ("auth.login", "auth.logout") and sf.bindings.get("auth", "").startswith("django.contrib")):
                    continue
                self._emit_store(n, repo.tech, "write", "django_session", base)
                if user_table:                   # login(): update_last_login saves the user; logout(): reads request.user
                    self._emit_store(n, repo.tech, "write" if base == "login" else "read", user_table, base)

    DRF_DEFAULT_AUTH = ["SessionAuthentication", "BasicAuthentication"]

    def _drf_authenticators(self, node):
        """Authentication class names that resolve request.user at `node` when it is in a DRF view (an APIView /
        ViewSet method or an @api_view function), else None. The view's authentication_classes (the most derived
        class that sets it, or @authentication_classes(...)) win over REST_FRAMEWORK['DEFAULT_AUTHENTICATION_CLASSES'],
        whose default is SessionAuthentication and BasicAuthentication. A class of the repository counts as the
        session authenticator when it derives from one."""
        sf = self.sf
        rx = re.compile(r"^\s+authentication_classes\s*(?::\s*[^=\n]+)?=\s*[\[(]([^\])]*)[\])]", re.M)
        names = None
        c = self._enclosing_class(node)
        cn = c.child_by_field_name("name") if c is not None else None
        if cn is not None and self._is_drf_class(sf.path, sf.node_text(cn)):
            for cf, ccls in self._class_mro(sf.path, sf.node_text(cn)):
                ci = self.idx.classes.classes[(cf, ccls)]
                m = rx.search("\n".join(self.idx.files[cf].lines[ci["start"] - 1:ci["end"]]))
                if m:
                    names = self._drf_list(m.group(1))
                    break
        else:
            p = node.parent
            while p is not None and p.type != "function_definition":
                p = p.parent
            d = p.parent if p is not None else None
            if d is None or d.type != "decorated_definition" or "api_view" not in sf.node_text(d)[:sf.node_text(d).find("def ")]:
                # a serializer, permission or authentication class of a DRF module receives the DRF Request too;
                # a plain Django class-based view (django.views.View, the auth mixins) gets the HttpRequest whose
                # user AuthenticationMiddleware loads, whatever else the module imports
                if not (c is not None and re.search(r"^\s*(?:from|import)\s+rest_framework\b", sf.text, re.M)) \
                        or (cn is not None and self._is_django_view_class(sf.path, sf.node_text(cn))):
                    return None
                d = None
            m = re.search(r"@\s*(?:[\w.]+\.)?authentication_classes\(\s*[\[(]([^\])]*)[\])]", sf.node_text(d)) if d is not None else None
            names = self._drf_list(m.group(1)) if m else None
        if names is None:
            m = next((x for x in (re.search(r"['\"]DEFAULT_AUTHENTICATION_CLASSES['\"]\s*:\s*[\[(]([^\])]*)[\])]", re.sub(r"#[^\n]*", "", f.text))
                                  for f in self.repo.files if "DEFAULT_AUTHENTICATION_CLASSES" in f.text and not f.is_test) if x), None)
            names = [x.split(".")[-1] for x in re.findall(r"['\"]([\w.]+)['\"]", m.group(1))] if m else list(self.DRF_DEFAULT_AUTH)
        out = []
        for nm in names:
            hit = self.repo._class_by_name.get(nm, [])
            out.append(nm + ("Session" if len(hit) == 1 and any("SessionAuthentication" in b for b in self._bases_closure(*hit[0])) else ""))
        return out

    # ------------------------------------------------------------------ assignments: routers, aliases, env, secrets
    def _aliases(self):
        self._assignments(emit=False)

    def _assignments(self, emit=True):
        sf, facts, repo = self.sf, self.facts, self.repo
        nodes = []
        for n in walk(sf.tree.root_node):
            if n.type == "assignment":
                nodes.append((n, n.child_by_field_name("left"), n.child_by_field_name("right")))
            elif n.type == "as_pattern" and n.parent is not None and n.parent.type == "with_item":
                tgt = n.child_by_field_name("alias")
                nodes.append((n, tgt.named_children[0] if tgt is not None and tgt.named_children else None, n.named_children[0] if n.named_children else None))
        for _pass in (0, 1):
            for n, left, right in nodes:
                if left is None or right is None or left.type not in ("identifier", "attribute"):
                    continue
                lt = sf.node_text(left); rt = sf.node_text(right)
                callee = rt.split("(")[0].strip()
                rparts = _chain(callee) or callee.split(".")
                root = next((".".join(rparts[:k]) for k in (3, 2, 1) if ".".join(rparts[:k]) in self.local_store or ".".join(rparts[:k]) in self.local_sdk or ".".join(rparts[:k]) in self.local_http), rparts[0])
                last = rparts[-1]
                # aliases come from constructors and factories, never from query or response results
                factory = right.type == "attribute" or (right.type == "subscript" and right.child_by_field_name("value") is not None and right.child_by_field_name("value").type != "call") or last[:1].isupper() or last in ("connect", "cursor", "client", "resource", "from_url", "create_engine", "get_database", "get_collection", "get_default_database", "session", "Session", "sessionmaker", "pipeline", "pool", "create_pool", "AsyncClient")
                bm = re.match(r"^(?:boto3|session)\.(?:client|resource)\(\s*['\"](s3|dynamodb|sqs)['\"]", rt)
                sm = re.match(r"^(?:boto3|session)\.(?:client|resource)\(\s*['\"]([\w-]+)['\"]", rt)
                if n.type != "assignment":
                    # `with X() as y`: only HTTP client sessions become aliases (a `with Session(engine) as session`
                    # ORM session is already handled by SESSION_RX and must not become a raw-driver store alias)
                    if root in self.local_http and factory and last in ("Session", "Client", "AsyncClient", "ClientSession"):
                        self.local_http.add(lt)
                        bu = re.search(r"\bbase_url\s*=\s*['\"](https?)://([A-Za-z0-9.-]+)", rt)
                        if bu: self.http_base[lt] = (bu.group(1), bu.group(2).lower())
                    continue
                if bm:
                    self.local_store[lt] = bm.group(1)
                elif root in self.local_store and lt not in self.local_store and factory:
                    self.local_store[lt] = self.local_store[root]
                    if self.local_store[lt] == "mongodb":
                        self._mongo_alias(lt, rt, right, root)
                elif root in self.local_sdk and lt not in self.local_sdk and factory:
                    self.local_sdk[lt] = self.local_sdk[root]
                    if sm:
                        self.sdk_service[lt] = f"AWS {sm.group(1).upper()}"
                    elif root in self.sdk_service:
                        self.sdk_service[lt] = self.sdk_service[root]
                elif root in self.local_http and factory and last in ("Session", "Client", "AsyncClient", "ClientSession"):
                    self.local_http.add(lt)
                    bu = re.search(r"\bbase_url\s*=\s*['\"](https?)://([A-Za-z0-9.-]+)", rt)
                    if bu: self.http_base[lt] = (bu.group(1), bu.group(2).lower())
                if _pass or not emit:
                    continue
                if re.search(r"(environ|getenv)", rt):
                    m = re.search(r"['\"]([A-Z0-9_]+)['\"]", rt)
                    if m: self.env_of_var[lt] = m.group(1)
                args = rt[len(callee):]
                if left.type == "identifier" and right.type == "call":
                    cname = callee.split(".")[-1]
                    if cname in ("Flask", "FastAPI", "Starlette", "Sanic", "Quart", "Bottle") and "(" in rt:
                        self.routers[lt] = True
                        facts.add("router", DET, self.ev(n), file=sf.path, local=lt, own_prefix=repo.const(_kwarg(args, "root_path")) or "", root=True)
                        facts.add("app", DET, self.ev(n), file=sf.path, framework=cname.lower())
                        self._deps_controls(n, args, "router", lt)
                    elif cname in ("Blueprint", "APIRouter", "APIBlueprint"):
                        self.routers[lt] = True
                        prefix = repo.const(_kwarg(args, "url_prefix") or _kwarg(args, "prefix")) or ""
                        facts.add("router", DET, self.ev(n), file=sf.path, local=lt, own_prefix=prefix, root=False)
                        self._deps_controls(n, args, "router", lt)
                    elif cname in ("Api", "Namespace") and sf.bindings.get(callee.split(".")[0], "").split(":")[0] in REST_PKGS:
                        self._rest_router(n, lt, cname, right, args)
                    elif cname == "namespace" and callee.split(".")[0] in self.rest_apis():
                        # flask-restx: ns = api.namespace("orders", path="/orders") creates and adds the namespace
                        self.routers[lt] = True
                        facts.add("router", DET, self.ev(n), file=sf.path, local=lt, own_prefix="", root=False)
                        self._mount(n, callee.split(".")[0], lt, _ns_path(repo, args) or "")
                if re.search(r"(SECRET|PASSWORD|API_KEY|TOKEN|PRIVATE_KEY)", lt, re.I) and right.type == "string" and looks_like_secret_literal(_lit(rt) or ""):
                    facts.add("weakness", DET, self.ev(n), file=sf.path, weakness_kind="plaintext_credentials", name=f"hard-coded {lt.split('.')[-1][:40]}")

    def _deps_controls(self, node, argtext, scope, router=None, caller_line=None):
        """dependencies=[Depends(f), ...] on an app, router, include_router or route decorator."""
        out = []
        for fn, scopes in _deps_in(_kwarg_nested(argtext, "dependencies")):
            out += self._dep(node, fn, scope, router, caller_line=caller_line, scopes=scopes)
        return out

    def _dep(self, node, fn, scope, router=None, caller_line=None, scopes=None, origin=None):
        """A dependency function: a control when its name says so or when its own dependency chain
        authenticates, an authz control for Security(f, scopes=[...]), and a call edge to its body.
        `origin` is the file that names the dependency when it is not this one (Annotated aliases)."""
        sf = self.sf
        out = []
        name = fn.split(".")[-1]
        optional = getattr(fn, "optional", False)
        kind = None if optional else classify_control(name)
        kinds = [(kind, f"Depends({name})")] if kind else []
        if kind not in BLOCKING_KINDS and not optional:
            kinds += [(k, f"Depends({name})") for k in sorted(self.repo.dep_kinds(origin or sf.path, fn))]
        if scopes and all(k != "authz" for k, _ in kinds):
            scope_list = ",".join(re.findall(r"[\w:.-]+", scopes))[:40]
            kinds.append(("authz", f"Security({name}, scopes={scope_list})"))
        for kind, label in kinds:
            attrs = dict(file=sf.path, control_kind=kind, name=label, scope=scope)
            if scope == "router":
                rf, rl = router if isinstance(router, tuple) else self.router_key(router)
                attrs.update(router=rl, router_file=rf, ordered=False)
            out.append(self.facts.add("control", DET, self.ev(node), **attrs))
        if origin:
            return out
        tfile, sym = (None, None)
        if fn.split(".")[0] in sf.bindings:
            tfile, sym = self.idx.resolve_symbol(sf, sf.bindings[fn.split(".")[0]])
            sym = sym if "." not in fn else name
        elif re.match(r"^\w+$", fn):
            tfile, sym = sf.path, fn
        if tfile and caller_line:
            self.facts.add("call_edge", DET, _ev(sf, caller_line), file=sf.path, line=caller_line, target_file=tfile, target_symbol=sym or name)
            if getattr(fn, "factory", False):
                self._factory_returns(tfile, sym or name)
        return out

    def _factory_returns(self, tfile, sym):
        """Depends(make_dep(...)): FastAPI runs the function the factory returns. Each function of the
        factory's file that it returns by name is reached from the factory."""
        tf = self.idx.files.get(tfile)
        done = self.repo.__dict__.setdefault("_factory_done", set())
        if tf is None or (tfile, sym) in done:
            return
        done.add((tfile, sym))
        m = re.search(r"^(?:async\s+)?def\s+" + re.escape(sym) + r"\s*\(", tf.text, re.M)
        if not m:
            return
        start = tf.line_of_offset(m.start())
        end = start
        for j in range(start, len(tf.lines)):
            if tf.lines[j].strip() and not tf.lines[j].startswith((" ", "\t", ")")):
                break
            end = j + 1
        defined = set(re.findall(r"^(?:async\s+)?def\s+(\w+)\s*\(", tf.text, re.M))
        for j in range(start, end):
            rm = re.match(r"\s*return\s+(.+)", tf.lines[j])
            if not rm:
                continue
            for name in re.findall(r"(?<![\w.])([A-Za-z_]\w*)\b(?!\s*[(.=])", rm.group(1)):
                if name in defined and name != sym:
                    self.facts.add("call_edge", DET, _ev(tf, j + 1), file=tfile, line=j + 1, target_file=tfile, target_symbol=name)

    # ------------------------------------------------------------------ decorated functions: routes, tasks, view controls
    def _decorated(self):
        sf, facts, repo = self.sf, self.facts, self.repo
        for n in walk(sf.tree.root_node):
            if n.type == "function_definition":
                self._function_deps(n)
            if n.type != "decorated_definition":
                continue
            fn = n.child_by_field_name("definition")
            if fn is not None and fn.type == "class_definition":      # @method_decorator(csrf_exempt, name="dispatch") class V(View)
                cname = sf.node_text(fn.child_by_field_name("name"))
                for d in (c for c in n.children if c.type == "decorator"):
                    self._csrf_exemption(d, self._deco_text(d), cname, handler_class=cname)
                self._class_routes(n, fn)
                continue
            if fn is None or fn.type != "function_definition":
                continue
            fname = sf.node_text(fn.child_by_field_name("name"))
            fline = sf.line(fn)
            cls = self.idx.classes.class_at(sf.path, fline)
            symbol = f"{cls}.{fname}" if cls else fname
            routes, controls, other = [], [], []
            decos = [c for c in n.children if c.type == "decorator"]
            hook = next(((i, HOOK_RX.match(self._deco_text(d))) for i, d in enumerate(decos) if HOOK_RX.match(self._deco_text(d))), None)
            if hook:        # a request hook, not a handler: only the decorators below the registration wrap it
                i, hm = hook
                kind, cond = self._hook_guard(fn, self._decorators_of(fn)[i + 1:])
                if kind:
                    self._hook_control(decos[i], hm.group(1), bool(hm.group(2)), fname, kind, cond)
                continue
            for pos, d in enumerate(decos):
                dt = self._deco_text(d)
                m = re.match(r"^([\w.]+)\.(route|get|post|put|patch|delete|head|options|api_route|websocket)\s*\((.*)\)\s*$", dt, re.S)
                if m and "." not in m.group(1) or (m and m.group(1).split(".")[-1] in ("bp", "app", "router", "blueprint", "api")):
                    args = m.group(3)
                    first = re.match(r"\s*(" + STRING_RX + r")(.*?)\1", args, re.S)
                    path = first.group(2) if first else (repo.const(args.split(",")[0]) if args.strip() and "=" not in args.split(",")[0] else None)
                    if path is None and (m.group(2) in HTTP_VERBS) and not args.strip():
                        path = ""
                    if path is None:
                        continue
                    if m.group(2) in ("route", "api_route"):
                        mm = re.search(r"methods\s*=\s*[\[({]([^\])}]*)", args)
                        methods = [x.upper() for x in re.findall(r"['\"](\w+)['\"]", mm.group(1))] if mm else ["GET"]
                    elif m.group(2) == "websocket":
                        methods = ["WS"]
                    else:
                        methods = [m.group(2).upper()]
                    routes.append((m.group(1).split(".")[-1], path, methods, d, args, pos))
                    continue
                if re.match(r"^(\w+\.)?(task|shared_task|periodic_task)\b", dt) and re.search(r"(celery|shared_task|\.task)", dt + sf.text[:2000]):
                    facts.add("entry_point", DET, _ev(sf, sf.line(d), fline), file=sf.path, protocol="amqp", method="TASK", path=fname, router="<tasks>", handler_file=sf.path, handler_symbol=symbol)
                    continue
                other.append((d, dt, pos))
            # a route decorator registers the function as decorated so far: decorators listed above it
            # wrap the registered function's caller-less copy and never run for requests through that route
            first_route = min((r[5] for r in routes), default=-1)
            ctl_pos = {}
            for d, dt, pos in other:
                name = dt.split("(")[0]
                args = dt[len(name):].strip("()")
                if self._csrf_exemption(d, dt, symbol, line=fline, handler_symbol=symbol):
                    continue
                kind = classify_control(name, args)
                if name.split(".")[-1] == "permission_classes":      # DRF @permission_classes([...]): one control per class
                    kind = None
                    for pc in self._drf_list(args.strip("[]()")):
                        pk, readonly = self.drf_permission(pc.split("(")[0])
                        if pk and not readonly and not routes:   # *OrReadOnly classes are per-method route controls (_emit_view)
                            controls.append(facts.add("control", DET, _ev(sf, sf.line(d)), file=sf.path, control_kind=pk, name=pc.split("(")[0][:60], scope="handler",
                                                      handler_file=sf.path, handler_symbol=symbol))
                if kind and routes and pos < first_route:
                    facts.add("unresolved", DET, _ev(sf, sf.line(d)), file=sf.path,
                              detail=f"@{name[:60]} in {sf.path} is listed above the route decorator of {symbol}(); the route registers the undecorated "
                                     f"function, so the decorator does not run for requests and is not counted as a control")
                    continue
                if kind:
                    scope = "route" if routes else "handler"
                    attrs = dict(file=sf.path, control_kind=kind, name=name[:60], scope=scope)
                    if scope == "handler":
                        attrs.update(handler_file=sf.path, handler_symbol=symbol)
                    cid = facts.add("control", DET, _ev(sf, sf.line(d)), **attrs)
                    ctl_pos[cid] = pos
                    controls.append(cid)
            if not routes:
                continue
            params = sf.node_text(fn.child_by_field_name("parameters")) if fn.child_by_field_name("parameters") is not None else ""
            payload_types = sorted({t for t in re.findall(r":\s*(?:(?:[\w.]+\.)?Annotated\[\s*)?([A-Z]\w*)", params) if t in repo.schemas and t not in repo.dep_alias})
            # a handler parameter typed with a request schema (pydantic BaseModel, SQLModel, ninja Schema)
            # is parsed and validated by the framework before the handler runs (422 on failure)
            # a parameter injected by the framework (`= Depends(fn)`, `= Security(fn)`, Annotated[T, Depends(fn)]) is the
            # dependency's return value, not the request body, so its type says nothing about validating the input
            pnode = fn.child_by_field_name("parameters")
            body_params = [sf.node_text(p) for p in (pnode.named_children if pnode is not None else [])]
            body_params = [p for p in body_params if not re.search(r"\b(Depends|Security)\s*\(", p)]
            body_types = {t for p in body_params for t in re.findall(r":\s*(?:(?:[\w.]+\.)?Annotated\[\s*)?([A-Z]\w*)", p)}
            validated = [t for t in payload_types if t not in self.models and t in body_types and t not in repo.config_schemas]
            if validated:
                facts.add("control", DET, _ev(sf, fline), file=sf.path, control_kind="input_validation", name=f"{validated[0]} (request schema)"[:60],
                          scope="handler", handler_file=sf.path, handler_symbol=symbol)
            body_text = sf.node_text(fn)
            payload_types += sorted({t for t in re.findall(r"\b([A-Z]\w*Form)\(", body_text) if t in repo.schemas})
            for local, path, methods, d, args, rpos in routes:
                rfile, rlocal = self.router_key(local)
                body = fn.child_by_field_name("body")
                rc = [c for c in controls if ctl_pos[c] > rpos] + self._deps_controls(d, args, "route", caller_line=sf.line(body) if body is not None else fline)
                for meth in methods:
                    facts.add("entry_point", DET, _ev(sf, sf.line(d), fline), file=sf.path, protocol="http", method=meth, path=path, router=rlocal, router_file=rfile,
                              route_controls=rc, handler_file=sf.path, handler_symbol=symbol, payload_types=payload_types)

    def _function_def(self, ref):
        """(file, def line) of a module-level function a view reference names (`views.fn`, `fn`), else None."""
        head, name = ref.split(".")[0], ref.split(".")[-1]
        f = self.sf.path
        if head in self.sf.bindings:
            f, _sym = self.idx.resolve_symbol(self.sf, self.sf.bindings[head])
        tf = self.idx.files.get(f) if f else None
        m = re.search(r"^(?:async\s+)?def\s+" + re.escape(name) + r"\s*\(", tf.text, re.M) if tf is not None else None
        return (tf, tf.line_of_offset(m.start())) if m else None

    def _csrf_exemption(self, node, text, target, line=None, where=None, **handler):
        """A decorator or wrapper that removes CSRF protection (`csrf_exempt`, Flask-WTF `csrf.exempt`,
        `method_decorator(csrf_exempt, ...)`) is a csrf_disabled weakness on that handler, never a control.
        The evidence starts on the handler's own `def` line when known, so the weakness lands on the
        handler rather than on the module."""
        name = text.split("(")[0]
        inner = text[len(name):].strip("()").split(",")[0].strip()
        if not is_csrf_exemption(name):
            if name.split(".")[-1] != "method_decorator" or not is_csrf_exemption(inner):
                return False
            name = inner
        if where:                       # a wrapper in urls.py: the weakness belongs to the wrapped view
            self.facts.add("weakness", DET, _ev(where[0], where[1]), file=where[0].path, weakness_kind="csrf_disabled", name=f"CSRF protection disabled on {target} ({name})"[:120])
            return True
        ev = _ev(self.sf, line) if line else self.ev(node)
        self.facts.add("weakness", DET, ev, file=self.sf.path, weakness_kind="csrf_disabled", name=f"CSRF protection disabled on {target} ({name})"[:120], **handler)
        return True

    def _function_deps(self, fn):
        """Parameters that carry FastAPI dependencies: `x = Depends(f)`, `x: Annotated[T, Depends(f)]`, `x: Alias`."""
        sf, repo = self.sf, self.repo
        pnode = fn.child_by_field_name("parameters")
        if pnode is None:
            return
        params = sf.node_text(pnode)
        if "Depends" not in params and "Security" not in params and not any(re.search(r":\s*" + re.escape(a) + r"\b", params) for a in repo.dep_alias):
            return
        fname = sf.node_text(fn.child_by_field_name("name"))
        cls = self.idx.classes.class_at(sf.path, sf.line(fn))
        symbol = f"{cls}.{fname}" if cls else fname
        body = fn.child_by_field_name("body")
        caller_line = sf.line(body) if body is not None else sf.line(fn)
        deps = {}
        for depfn, scopes in _deps_in(params):
            deps[depfn] = deps.get(depfn) or scopes
        alias_deps = set()
        for a, (depfn, _typ, afile) in repo.dep_alias.items():
            if depfn and re.search(r":\s*" + re.escape(a) + r"\b", params):
                alias_deps.add((depfn, afile, repo.alias_scopes.get(a)))
        for depfn in sorted(deps):
            for cid in self._dep(pnode, depfn, "handler", caller_line=caller_line, scopes=deps[depfn]):
                f = self.facts.get(cid); f["handler_file"] = sf.path; f["handler_symbol"] = symbol
        for depfn, afile, scopes in sorted(alias_deps, key=lambda t: (t[0], t[1], t[2] or "")):
            name = depfn.split(".")[-1]
            for cid in self._dep(pnode, depfn, "handler", scopes=scopes, origin=afile):
                f = self.facts.get(cid); f["handler_file"] = sf.path; f["handler_symbol"] = symbol
            af = self.idx.files.get(afile)
            tfile, tsym = afile, name
            if af is not None and depfn.split(".")[0] in af.bindings:
                tfile, tsym = self.idx.resolve_symbol(af, af.bindings[depfn.split(".")[0]])
                tsym = tsym or name
            if tfile:
                self.facts.add("call_edge", DET, _ev(sf, caller_line), file=sf.path, line=caller_line, target_file=tfile, target_symbol=tsym)

    def _request_fields(self):
        sf = self.sf
        by_line = {}
        for m in re.finditer(r"request\.(?:json|form|args|values|data|get_json\(\))(?:\.get\(|\[)\s*['\"](\w+)['\"]", sf.text):
            by_line.setdefault(sf.line_of_offset(m.start()), set()).add(m.group(1))
        for line, fields in sorted(by_line.items()):
            self.facts.add("schema", DET, _ev(sf, line), file=sf.path, name="request fields", fields=[{"name": f, "type": "request"} for f in sorted(fields)], schema_kind="request")

    def _view_class(self, ref):
        """(file, class, info) for a view reference: a local class or an imported one."""
        sf, C = self.sf, self.idx.classes
        head, name = ref.split(".")[0], ref.split(".")[-1]
        cands = []
        if (sf.path, name) in C.classes:
            cands.append(sf.path)
        if head in sf.bindings:
            f, sym = self.idx.resolve_symbol(sf, sf.bindings[head])
            if f:
                cands.append(f)
        for f in cands:
            if (f, name) in C.classes:
                return f, name, C.classes[(f, name)]
        return None

    def _class_methods(self, f, cls, info):
        lines = self.idx.files[f].lines[info["start"] - 1:info["end"]]
        return {m.group(1): info["start"] + i for i, l in enumerate(lines) for m in [re.match(r"\s+(?:async\s+)?def\s+(\w+)\s*\(", l)] if m}

    def _bases_closure(self, f, cls, depth=0):
        """Base class names, following bases declared in the repository."""
        info = self.idx.classes.classes.get((f, cls))
        if not info or depth > 5:
            return []
        out = []
        for b, _g in info["bases"]:
            out.append(b.split(".")[-1])
            hit = next(((bf, bc) for (bf, bc) in self.idx.classes.classes if bc == b.split(".")[-1] and self.idx.files[bf].lang == "python"), None)
            if hit:
                out += self._bases_closure(hit[0], hit[1], depth + 1)
        return out

    SAFE_VERBS = ("GET", "HEAD", "OPTIONS", "ANY")

    @staticmethod
    def drf_permission(name):
        """(control kind or None, applies to unsafe methods only) for a DRF permission class name."""
        if name == "AllowAny":
            return None, False
        readonly = name.endswith("OrReadOnly") or name.endswith("OrAnonReadOnly")
        if re.search(r"Admin|Owner|Permission|Staff|Role|DjangoModel|DjangoObject", name):
            return "authz", readonly
        if "Authenticated" in name:
            return "authn", readonly
        return classify_control(name), readonly

    def _drf_list(self, text):
        return [x.strip().strip("'\"").split(".")[-1] for x in re.split(r",(?![^()]*\))", text or "") if x.strip()]

    def _drf_controls(self, names, f, line):
        """[(control id, unsafe methods only)] for DRF permission class names."""
        out = []
        for n in names:
            kind, readonly = self.drf_permission(n.split("(")[0])
            if kind:
                out.append((self.facts.add("control", DET, _ev(self.idx.files[f], line), file=f, control_kind=kind, name=n.split("(")[0][:60], scope="route"), readonly))
        return out

    def _drf_default_controls(self):
        """REST_FRAMEWORK['DEFAULT_PERMISSION_CLASSES']: applies to DRF views that set no permission_classes."""
        out = []
        for f, line, names in self.repo.drf_defaults:
            for n in names:
                kind, readonly = self.drf_permission(n)
                if kind:
                    out.append((self.facts.add("control", DET, _ev(self.idx.files[f], line), file=f, control_kind=kind, name=f"DEFAULT_PERMISSION_CLASSES:{n}", scope="route"), readonly))
        return out

    def _class_decorators(self, f, cls):
        """[(decorator text, line)] written on the class statement (`@method_decorator(login_required, name="dispatch")`)."""
        node = self._class_node(f, cls)
        if node is None or node.parent is None or node.parent.type != "decorated_definition":
            return []
        csf = self.idx.files[f]
        return [(csf.node_text(next((c for c in d.named_children if c.type != "comment"), d)).lstrip("@").strip(), csf.line(d)) for d in node.parent.children if d.type == "decorator"]

    def _view_controls(self, f, cls, info, node):
        """Controls of a class-based Django / DRF view -> ([(control id, unsafe methods only)], anonymous).
        permission_classes: the most derived class in the repository that sets it wins, replacing the DRF
        default (an empty or AllowAny-only list makes the view anonymous). Access mixins anywhere in the
        bases, and method_decorator(...) on the class (name="dispatch") or on its dispatch method, apply too."""
        ctl, anonymous, perms = [], False, None
        mro = self._class_mro(f, cls)
        for cf, ccls in mro:
            ci = self.idx.classes.classes[(cf, ccls)]
            lines = self.idx.files[cf].lines[ci["start"] - 1:ci["end"]]
            for i, l in enumerate(lines):
                m = re.match(r"^\s+permission_classes\s*(?::\s*[^=\n]+)?=\s*[\[(]([^\])]*)[\])]", l)     # typed: `permission_classes: T = (...)`
                if m:
                    perms = (self._drf_list(m.group(1)), cf, ci["start"] + i)
                    break
            if perms:
                break
        if perms is not None:
            names, pf, pline = perms
            anonymous = not names or all(n == "AllowAny" for n in names)
            ctl += self._drf_controls(names, pf, pline)
        elif self._is_drf_class(f, cls):
            ctl += self._drf_default_controls()
        mixins = {b for cf, ccls in mro for b, _g in self.idx.classes.classes[(cf, ccls)]["bases"]}
        for mixin, kind in (("LoginRequiredMixin", "authn"), ("PermissionRequiredMixin", "authz"), ("UserPassesTestMixin", "authz")):
            if mixin in mixins:
                ctl.append((self.facts.add("control", DET, self.ev(node), file=self.sf.path, control_kind=kind, name=mixin, scope="route"), False))
        for cf, ccls in mro:
            decos = self._class_decorators(cf, ccls)
            csf = self.idx.files[cf]
            ci = self.idx.classes.classes[(cf, ccls)]
            for i in range(ci["start"] - 1, ci["end"]):        # @method_decorator(X) directly above `def dispatch`
                if re.match(r"^\s+(?:async\s+)?def\s+dispatch\s*\(", csf.lines[i]):
                    j = i - 1
                    while j >= ci["start"] and csf.lines[j].strip().startswith("@"):
                        decos.append((csf.lines[j].strip().lstrip("@"), j + 1)); j -= 1
            for text, line in decos:
                m = re.match(r"^(?:[\w.]+\.)?method_decorator\(\s*(\[[^\]]*\]|\([^)]*\)|[\w.]+(?:\([^()]*\))?)\s*(?:,\s*name\s*=\s*['\"](\w+)['\"])?", text)
                if not m or (m.group(2) and m.group(2) != "dispatch"):
                    continue
                for d in re.findall(r"[\w.]+(?:\([^()]*\))?", m.group(1).strip("[]()") if m.group(1)[:1] in "[(" else m.group(1)):
                    name = d.split("(")[0]
                    kind = classify_control(name.split(".")[-1], d[len(name):].strip("()"))
                    if kind:
                        ctl.append((self.facts.add("control", DET, _ev(csf, line), file=cf, control_kind=kind, name=name[:60], scope="route"), False))
        return ctl, anonymous

    DJANGO_VIEW_BASES = re.compile(r"^(View|TemplateView|RedirectView|ListView|DetailView|CreateView|UpdateView|DeleteView|FormView|ArchiveIndexView|"
                                   r"\w*(?:Year|Month|Week|Day|Date)\w*View|LoginRequiredMixin|PermissionRequiredMixin|UserPassesTestMixin|AccessMixin)$")

    def _is_django_view_class(self, f, cls, depth=0):
        """Does the class derive from a Django (not DRF) class-based view or access mixin: a base imported from
        django.views / django.contrib.auth.mixins, or a repository base that does?"""
        info = self.idx.classes.classes.get((f, cls))
        if not info or depth > 6:
            return False
        bsf = self.idx.files.get(f)
        for b, _g in info["bases"]:
            spec = (bsf.bindings.get(b.split(".")[0], "") if bsf is not None else "").replace(":", ".")
            if spec.startswith("rest_framework"):
                continue
            if spec.startswith(("django.views", "django.contrib.auth.mixins")) or (not spec and self.DJANGO_VIEW_BASES.match(b.split(".")[-1]) and "." not in b):
                return True
            key = self.repo.resolve_base(f, b.split(".")[-1])
            if key and key != (f, cls) and self._is_django_view_class(key[0], key[1], depth + 1):
                return True
        return False

    def _is_drf_class(self, f, cls):
        return any(re.search(r"APIView$|ViewSet$|ViewSetMixin$", b) for b in self._bases_closure(f, cls))

    @classmethod
    def _for_verb(cls, ctl, verb):
        return [c for c, readonly in ctl if not (readonly and verb in cls.SAFE_VERBS)]

    GENERIC_METHODS = [("ListCreate", ("GET", "POST")), ("RetrieveUpdateDestroy", ("GET", "PUT", "PATCH", "DELETE")), ("RetrieveUpdate", ("GET", "PUT", "PATCH")),
                       ("RetrieveDestroy", ("GET", "DELETE")), ("List", ("GET",)), ("Create", ("POST",)), ("Retrieve", ("GET",)), ("Update", ("PUT", "PATCH")), ("Destroy", ("DELETE",)),
                       ("TemplateView", ("GET",)), ("ListView", ("GET",)), ("DetailView", ("GET",)), ("CreateView", ("GET", "POST")), ("UpdateView", ("GET", "POST")),
                       ("DeleteView", ("GET", "POST")), ("FormView", ("GET", "POST")), ("RedirectView", ("GET",))]
    VERB_METHODS = {"get": "GET", "post": "POST", "put": "PUT", "patch": "PATCH", "delete": "DELETE", "head": "HEAD"}

    def _function_view(self, ref):
        """(methods from @api_view, permission_classes names or None, is a DRF view) of a function view."""
        hit = self._function_def(ref)
        if not hit:
            return None
        tf, line = hit
        decos, j = [], line - 2
        while j >= 0 and tf.lines[j].strip().startswith(("@", "#")):
            decos.append(tf.lines[j].strip()); j -= 1
        text = " ".join(decos)
        api = re.search(r"@(?:[\w.]+\.)?api_view\(\s*(?:http_method_names\s*=\s*)?[\[(]([^\])]*)", text)
        api_bare = re.search(r"@(?:[\w.]+\.)?api_view\b", text)
        perms = re.search(r"@(?:[\w.]+\.)?permission_classes\(\s*[\[(]([^\])]*)[\])]", text)
        methods = [x.upper() for x in re.findall(r"['\"](\w+)['\"]", api.group(1))] if api else (["GET"] if api_bare else [])
        return methods, (self._drf_list(perms.group(1)) if perms else None), bool(api_bare)

    def _emit_view(self, node, route, ref, prefix_router="urlpatterns"):
        """One entry point per HTTP method a view handles; function views stay ANY unless @api_view lists methods."""
        hit = self._view_class(ref)
        if not hit:
            fv = self._function_view(ref)
            methods, ctl, anon = ["ANY"], [], False
            if fv:
                methods = fv[0] or ["ANY"]
                if fv[2] and fv[1] is None:
                    ctl = self._drf_default_controls()       # @api_view without @permission_classes: the DRF default
                elif fv[1] is not None:                     # @permission_classes replaces the default; its classes are handler
                    anon = not fv[1] or all(n == "AllowAny" for n in fv[1])     # controls of the function, *OrReadOnly ones per method here
                    tf, line = self._function_def(ref)
                    ctl = self._drf_controls([n for n in fv[1] if self.drf_permission(n)[1]], tf.path, line)
            for v in methods:
                self.facts.add("entry_point", DET, self.ev(node), file=self.sf.path, protocol="http", method=v, path=route, router=prefix_router, route_controls=self._for_verb(ctl, v),
                               handler_ref=ref[:120], **({"anonymous": True} if anon else {}))
            return
        f, cls, info = hit
        methods = self._class_methods(f, cls, info)
        bases = self._bases_closure(f, cls)
        ctl, anon = self._view_controls(f, cls, info, node)
        out = [(v, f"{cls}.{m}") for m, v in self.VERB_METHODS.items() if m in methods]
        if not out:
            for key, verbs in self.GENERIC_METHODS:
                if any(b.startswith(key) or b.endswith(key) for b in bases):
                    out = [(v, f"{cls}.dispatch") for v in verbs]
                    break
        for v, sym in out or [("ANY", f"{cls}.dispatch")]:
            attrs = dict(handler_file=f, handler_symbol=sym) if sym.split(".")[-1] in methods else dict(handler_scope="class", handler_file=f, handler_class=cls)
            self.facts.add("entry_point", DET, self.ev(node), file=self.sf.path, protocol="http", method=v, path=route, router=prefix_router, route_controls=self._for_verb(ctl, v),
                           **attrs, **({"anonymous": True} if anon else {}))

    VIEWSET_HOOKS = {"list": ("get_queryset",), "retrieve": ("get_object", "get_queryset"), "create": ("perform_create",), "update": ("perform_update",),
                     "partial_update": ("perform_update",), "destroy": ("perform_destroy",)}
    VIEWSET_ACTIONS = [("list", "GET", False), ("create", "POST", False), ("retrieve", "GET", True), ("update", "PUT", True), ("partial_update", "PATCH", True), ("destroy", "DELETE", True)]

    def _emit_viewset(self, node, prefix, ref, prefix_router="urlpatterns"):
        hit = self._view_class(ref)
        if not hit:
            return
        f, cls, info = hit
        methods = self._class_methods(f, cls, info)
        bases = " ".join(self._bases_closure(f, cls))
        ctl, anon = self._view_controls(f, cls, info, node)
        if "ModelViewSet" in bases and "ReadOnly" not in bases:
            acts = {a for a, _v, _d in self.VIEWSET_ACTIONS}
        elif "ReadOnlyModelViewSet" in bases:
            acts = {"list", "retrieve"}
        else:
            acts = {a for a, mix in (("list", "ListModelMixin"), ("create", "CreateModelMixin"), ("retrieve", "RetrieveModelMixin"), ("update", "UpdateModelMixin"),
                                     ("partial_update", "UpdateModelMixin"), ("destroy", "DestroyModelMixin")) if mix in bases}
        acts |= {a for a, _v, _d in self.VIEWSET_ACTIONS if a in methods}
        base = prefix.strip("/")
        for a, verb, detail in self.VIEWSET_ACTIONS:
            if a in acts:
                path = f"/{base}/{{pk}}" if detail else f"/{base}"
                hook = next((x for x in (a,) + self.VIEWSET_HOOKS[a] if x in methods), None)     # an inherited action runs the hooks the class overrides
                h = dict(handler_file=f, handler_symbol=f"{cls}.{hook}") if hook else dict(handler_scope="class", handler_file=f, handler_class=cls)
                self.facts.add("entry_point", DET, self.ev(node), file=self.sf.path, protocol="http", method=verb, path=path, router=prefix_router,
                               route_controls=self._for_verb(ctl, verb), **h, **({"anonymous": True} if anon else {}))
        text = self.idx.files[f].lines
        for i in range(info["start"] - 1, info["end"]):
            m = re.match(r"\s*@action\((.*)\)\s*$", text[i])
            if not m:
                continue
            dm = re.search(r"\bdef\s+(\w+)", " ".join(text[i + 1:i + 4]))
            if not dm:
                continue
            detail = re.search(r"detail\s*=\s*True", m.group(1)) is not None
            verbs = re.findall(r"['\"](get|post|put|patch|delete)['\"]", m.group(1).lower()) or ["get"]
            up = re.search(r"url_path\s*=\s*['\"]([^'\"]+)['\"]", m.group(1))
            seg = up.group(1) if up else dm.group(1)
            path = f"/{base}/{{pk}}/{seg}" if detail else f"/{base}/{seg}"
            for v in verbs:
                self.facts.add("entry_point", DET, self.ev(node), file=self.sf.path, protocol="http", method=v.upper(), path=path, router=prefix_router,
                               route_controls=self._for_verb(ctl, v.upper()), handler_file=f, handler_symbol=f"{cls}.{dm.group(1)}", **({"anonymous": True} if anon else {}))

    def _django_urls(self):
        sf, facts = self.sf, self.facts
        repo = self.repo
        has_urlpatterns = bool(re.search(r"^urlpatterns\s*(\+)?=", sf.text, re.M))
        if not has_urlpatterns and not any(f == sf.path for f, _n in repo.imported_url_lists):
            return
        # root = named by a ROOT_URLCONF; without any resolvable ROOT_URLCONF, a urlconf nothing includes
        is_root = sf.path in repo.root_urlconfs or (sf.path not in repo.included_urlconfs and (not repo.root_urlconfs or "admin.site.urls" in sf.text))
        if has_urlpatterns:
            facts.add("router", DET, _ev(sf, 1), file=sf.path, local="urlpatterns", own_prefix="", root=bool(is_root))
        registered = {}
        for m in re.finditer(r"^(\w+)\.register\(\s*r?['\"]([^'\"]*)['\"]\s*,\s*([\w.]+)", sf.text, re.M):
            registered.setdefault(m.group(1), []).append((m.group(2), m.group(3), sf.line_of_offset(m.start())))
        used_routers = set()
        text_nc = re.sub(r"#[^\n]*", "", sf.text)
        default_routers = set(re.findall(r"^(\w+)\s*(?::[^=\n]+)?=\s*(?:[\w.]+\.)?DefaultRouter\(", text_nc, re.M))
        nested = self._django_nested_lists()       # list node id -> local name of a URL list mounted by include([...])
        for n in walk(sf.tree.root_node):
            if n.type != "call":
                continue
            fn = n.child_by_field_name("function"); args = n.child_by_field_name("arguments")
            if fn is None or args is None or sf.node_text(fn) not in ("path", "re_path", "url") or not args.named_child_count:
                continue
            route = _lit(sf.node_text(args.named_children[0]))
            if route is None or args.named_child_count < 2:
                continue
            if sf.node_text(fn) in ("re_path", "url"):
                route = _regex_route(route)
            owner = self._django_owner_list(n, nested)
            target = sf.node_text(args.named_children[1])
            rinc = re.match(r"include\(\s*(?:\(\s*)?(\w+)\.urls\s*[,)]", target)     # include(router.urls) / include((router.urls, "ns"))
            if rinc and (rinc.group(1) in registered or rinc.group(1) in default_routers):
                used_routers.add(rinc.group(1))
                for prefix, ref, _line in registered.get(rinc.group(1), ()):
                    self._emit_viewset(n, route.rstrip("/") + "/" + prefix if route else prefix, ref, owner)
                if rinc.group(1) in default_routers:   # DefaultRouter's API root view at the include prefix
                    self._provided_route(n, owner, "GET", route, "djangorestframework DefaultRouter")
                continue
            if re.fullmatch(r"\s*include\(\s*(?:['\"]debug_toolbar\.urls['\"]|debug_toolbar\.urls)\s*[,)].*", target, re.S):
                self._debug_toolbar(n, owner, route)
                continue
            inner = self._django_include_list(args.named_children[1], nested)
            if inner:                              # include([...]) / include(([...], "ns")) / include(module_level_list)
                facts.add("router_mount", DET, self.ev(n), file=sf.path, parent=owner, prefix=route, child_file=sf.path, child_local=inner)
                continue
            imp = self._imported_list(args.named_children[1])
            if imp:                                # include(api_patterns) with `from api.urls import api_patterns`
                facts.add("router_mount", DET, self.ev(n), file=sf.path, parent=owner, prefix=route, child_file=imp[0], child_local=imp[1])
                continue
            inc = _INCLUDE_RX.match(target)
            tfile = _include_file(self.idx, sf, inc) if inc else None
            if inc and (inc.group(1) or tfile):
                if tfile:
                    facts.add("router_mount", DET, self.ev(n), file=sf.path, parent=owner, prefix=route, child_file=tfile, child_local="urlpatterns")
                continue
            sm = re.fullmatch(r"\s*([\w.]+)\.urls\s*", target)
            site = repo.site_of(sf, sm.group(1)) if sm else None
            if site:                               # admin.site.urls, or the urls of another AdminSite instance
                self._django_admin(n, owner, route, site)
                continue
            if "include(" in target or "admin.site" in target:
                continue
            wm = re.match(r"^\s*([\w.]+)\(\s*([\w.]+(?:\.as_view\(.*\))?)\s*\)\s*$", target, re.S)     # path("hook", csrf_exempt(views.hook))
            if wm and not wm.group(1).endswith(".as_view") and is_csrf_exemption(wm.group(1)):
                target = wm.group(2)                                                                   # the wrapped view is the handler
                inner = re.sub(r"\.as_view\(.*$", "", target, flags=re.S)
                self._csrf_exemption(n, wm.group(1), inner, where=self._function_def(inner))
            ref = re.sub(r"\.as_view\(.*$", "", target, flags=re.S)
            self._emit_view(n, route, ref, owner)
        mounted = set(nested.values()) | getattr(self, "_mlist_done", set())
        for name, items in sorted(getattr(self, "_mlist_routers", {}).items()):     # NAME = [...] + router.urls
            if name not in mounted:
                continue
            for rv, at in items:
                if rv in registered or rv in default_routers:
                    used_routers.add(rv)
                    for prefix, ref, _line in registered.get(rv, ()):
                        self._emit_viewset(at, prefix, ref, name)
                    if rv in default_routers:
                        self._provided_route(at, name, "GET", "", "djangorestframework DefaultRouter")
        for rv, regs in sorted(registered.items()):        # urlpatterns += router.urls
            if rv not in used_routers and has_urlpatterns and re.search(r"\b" + re.escape(rv) + r"\.urls\b", sf.text):
                for prefix, ref, line in regs:
                    self._emit_viewset(self._node_at_line(line), prefix, ref)
        for rv in sorted(default_routers - used_routers):  # urlpatterns = router.urls: the API root at the URLconf's own prefix
            at = next((x for x in walk(sf.tree.root_node) if x.type == "attribute" and sf.node_text(x) == rv + ".urls"), None)
            owner = self._django_owner_list(at, nested) if at is not None else None
            if at is not None and (has_urlpatterns or owner != "urlpatterns"):   # not a router nothing in this file mounts
                self._provided_route(at, owner, "GET", "", "djangorestframework DefaultRouter")
        for x in walk(sf.tree.root_node):                  # urlpatterns += debug_toolbar_urls(prefix=...)
            if x.type == "call" and sf.node_text(x.child_by_field_name("function")) == "debug_toolbar_urls" \
                    and sf.bindings.get("debug_toolbar_urls", "").startswith("debug_toolbar"):
                a = x.child_by_field_name("arguments")
                first = a.named_children[0] if a is not None and a.named_child_count else None
                if first is not None and first.type == "keyword_argument":
                    first = first.child_by_field_name("value")
                pre = _lit(sf.node_text(first)) if first is not None else "__debug__"
                if pre is not None:
                    self._debug_toolbar(x, self._django_owner_list(x, nested), pre)

    DJDT_ROUTES = [("GET", "render_panel"), ("POST", "sql_select"), ("POST", "sql_explain"), ("POST", "sql_profile"),
                   ("GET", "template_source"), ("GET", "history_sidebar"), ("GET", "history_refresh")]

    def _url_guard(self, node):
        """(conditional, off) for a URL registration: inside an `if` (or `x if c else y`) on DEBUG, the installed apps
        or a testing flag it exists only in some configurations; `off` when the test is a plain DEBUG check, the
        registration is in its true branch and every settings module sets DEBUG = False."""
        sf, p, cond, off = self.sf, node, False, False
        while p.parent is not None:
            q = p.parent
            if q.type in ("if_statement", "conditional_expression"):
                c = q.child_by_field_name("condition") if q.type == "if_statement" else (q.named_children[1] if q.named_child_count > 2 else None)
                ctext = sf.node_text(c) if c is not None else ""
                if re.search(r"\bDEBUG\b|debug_toolbar|INSTALLED_APPS|TESTING|\bTEST\b", ctext):
                    cond = True
                    in_true = (q.child_by_field_name("consequence") == p) if q.type == "if_statement" else (q.named_children[0] == p)
                    if in_true and re.fullmatch(r"\s*(?:settings\.)?DEBUG\s*", ctext) and self.repo.django_debug_off:
                        off = True
            p = q
        return cond, off

    def _provided_route(self, n, owner, method, path, provider, conditional=False):
        """An entry point a library's URL set serves, on the URL list that mounts it (so its prefixes apply)."""
        self.facts.add("entry_point", DET, self.ev(n), file=self.sf.path, protocol="http", method=method, path=path or "/", router=owner, route_controls=[],
                       handler_scope="provided", provided_by=provider, infrastructure=False, **({"conditional": True} if conditional else {}))

    def _debug_toolbar(self, n, owner, prefix):
        """django-debug-toolbar: toolbar.get_urls() (render_panel) and the URLs of its default panels (SQL, templates,
        history), under the include prefix; conditional when registered under a DEBUG (or installed-apps) test."""
        cond, off = self._url_guard(n)
        if off:
            return
        for method, view in self.DJDT_ROUTES:
            self._provided_route(n, owner, method, prefix.strip("/") + "/" + view, "django-debug-toolbar", conditional=cond)

    def _django_admin(self, n, owner, route, site="default"):
        """path("admin/", admin.site.urls) (or the urls of another AdminSite instance): the URLs of
        AdminSite.get_urls() and, for each model registered on that site, ModelAdmin.get_urls() (Django 5: logout
        is POST only; UserAdmin adds the password page). Every page but login runs behind admin_view (an active
        staff session). The pages read the session and the user; the model pages read the model's table (and the
        tables its form's choice fields list); writes and the history page use django_admin_log."""
        sf, facts, repo = self.sf, self.facts, self.repo
        local = "<django-admin>" if site == "default" else f"<django-admin:{site[1]}>"
        facts.add("router_mount", DET, self.ev(n), file=sf.path, parent=owner, prefix=route, child_file=sf.path, child_local=local)
        done = self.__dict__.setdefault("_admin_done", set())
        if site in done:
            return
        done.add(site)
        facts.add("router", DET, self.ev(n), file=sf.path, local=local, own_prefix="", root=False)
        # a site class that overrides has_permission/admin_view (or one the repository does not hold) decides access
        # itself: the staff session is then only conditional
        cid = facts.add("control", DET, self.ev(n), file=sf.path, control_kind="authn", name="django admin staff session", scope="route",
                        **({"conditional": True} if repo.admin_site_overrides(site) else {}))
        base = (["django_session"] if repo.django_db_sessions else []) + ([repo.django_user_table] if repo.django_user_table else [])
        log, ct = "django_admin_log", "django_content_type"
        lo, hi = _py_requirement(self.idx, "Django") or (None, None)     # the Django versions the project allows

        def add(method, path, tables=(), writes=(), public=False):
            eid = facts.add("entry_point", DET, self.ev(n), file=sf.path, protocol="http", method=method, path=path, router=local, route_controls=[] if public else [cid],
                            handler_scope="provided", provided_by="django.contrib.admin", infrastructure=False)
            for t in dict.fromkeys(base + list(tables)):
                facts.add("store_access", DET, self.ev(n), file=sf.path, technology=repo.tech, operation="write" if t in writes else "read", logical_name=t,
                          method="django admin", entry_fact=eid)
        add("GET", "/", [log])
        add("GET", "/login", public=True)
        add("POST", "/login", writes=["django_session"], public=True)
        for v in (("POST",) if lo is not None and lo >= (5, 0, 0) else ("GET", "POST")):     # GET until Django 5.0 (or an unknown version)
            add(v, "/logout", writes=["django_session"])
        add("GET", "/password_change")
        add("POST", "/password_change", writes=[repo.django_user_table, "django_session"])
        add("GET", "/password_change/done")
        if hi is None or hi > (2, 0, 0):         # AdminSite.autocomplete_view arrived in Django 2.0
            add("GET", "/autocomplete")
        add("GET", "/jsi18n")
        add("GET", "/r/{content_type_id}/{object_id}", [ct])
        models = repo.django_admin_models(site)
        for app in dict.fromkeys(a for a, *_r in models):
            add("GET", f"/{app}")
        for app, model, reads, deletes, writes, user_admin in models:
            mp = f"/{app}/{model}"
            own = reads[:1]
            add("GET", mp, reads)
            add("POST", mp, reads + [log] + deletes + writes, writes=own + [log] + deletes + writes)      # list_editable and the delete_selected action
            add("GET", mp + "/add", reads)
            add("POST", mp + "/add", reads + [log] + writes, writes=own + [log] + writes)
            add("GET", mp + "/{object_id}", reads)
            add("GET", mp + "/{object_id}/change", reads)
            add("POST", mp + "/{object_id}/change", reads + [log] + writes, writes=own + [log] + writes)
            add("GET", mp + "/{object_id}/delete", reads + deletes)
            add("POST", mp + "/{object_id}/delete", reads + [log] + deletes + writes, writes=own + [log] + deletes + writes)
            add("GET", mp + "/{object_id}/history", reads + [log, ct])
            if user_admin:                       # UserAdmin.get_urls(): <id>/password/ (user_change_password)
                add("GET", mp + "/{object_id}/password", reads)
                add("POST", mp + "/{object_id}/password", reads + [log], writes=own + [log])

    @staticmethod
    def _unwrap(node):
        while node is not None and node.type == "parenthesized_expression" and node.named_child_count:
            node = node.named_children[0]
        return node

    def _include_arg(self, target):
        """The patterns argument of an include(...) call node: the list / name / router.urls, a (patterns,
        app_namespace) tuple unwrapped; None when target is not include()."""
        target = self._unwrap(target)
        if target is None or target.type != "call" or self.sf.node_text(target.child_by_field_name("function")) not in ("include", "urls.include"):
            return None
        a = target.child_by_field_name("arguments")
        arg = self._unwrap(a.named_children[0]) if a is not None and a.named_child_count else None
        if arg is not None and arg.type == "tuple" and arg.named_child_count:
            arg = self._unwrap(arg.named_children[0])
        return arg

    def _django_include_list(self, target, nested):
        """Local name of the URL list an include(...) target mounts when it is a list in this file: Django's
        include() takes a list of path()s, a (patterns, app_namespace) tuple, or a list variable."""
        arg = self._include_arg(target)
        if arg is None:
            return None
        if arg.type == "identifier":
            nodes = self._module_lists()[0].get(self.sf.node_text(arg))
            arg = nodes[0] if nodes else None
        return nested.get(arg.id) if arg is not None and arg.type == "list" else None

    def _imported_list(self, target):
        """(file, name) of a URL list variable an include(...) target imports from another module
        (`from api.urls import api_patterns`; include(api_patterns)), else None."""
        arg = self._include_arg(target)
        if arg is None or arg.type != "identifier":
            return None
        name = self.sf.node_text(arg)
        if name in self._module_lists()[0] or name not in self.sf.bindings:
            return None
        tf, sym = self.idx.resolve_symbol(self.sf, self.sf.bindings[name])
        return (tf, sym) if tf and sym and tf != self.sf.path else None

    def _module_lists(self):
        """({NAME: [list nodes]}, {NAME: [names of other module lists it concatenates]}) of module-level URL lists
        other than urlpatterns: `NAME = [...]`, `NAME += [...]`, `NAME = [...] + [...]`, `NAME = other + [...]`."""
        if getattr(self, "_mlists", None) is not None:
            return self._mlists
        out, refs, rts = {}, {}, {}

        def operands(node):
            node = self._unwrap(node)
            if node is not None and node.type == "binary_operator" and self.sf.node_text(node.child_by_field_name("operator")) == "+":
                return operands(node.child_by_field_name("left")) + operands(node.child_by_field_name("right"))
            return [node] if node is not None else []
        for st in self.sf.tree.root_node.named_children:
            a = st.named_children[0] if st.type == "expression_statement" and st.named_child_count else None
            if a is None or a.type not in ("assignment", "augmented_assignment"):
                continue
            left = a.child_by_field_name("left")
            if left is None or left.type != "identifier" or self.sf.node_text(left) == "urlpatterns":
                continue
            if a.type == "augmented_assignment" and self.sf.node_text(a.child_by_field_name("operator")) != "+=":
                continue
            ops = operands(a.child_by_field_name("right"))
            lists = [o for o in ops if o.type == "list"]
            # router.urls operands: a DRF router's URLs concatenated into the list
            rops = [o for o in ops if o.type == "attribute" and re.fullmatch(r"\w+\.urls", self.sf.node_text(o))]
            name = self.sf.node_text(left)
            if not (lists or rops and len(ops) > 1) or any(o.type not in ("list", "identifier") and o not in rops for o in ops):
                if a.type == "assignment":
                    out.pop(name, None); refs.pop(name, None); rts.pop(name, None)       # rebound to something else
                continue
            if a.type == "assignment":
                out[name], refs[name], rts[name] = [], [], []
            elif name not in out:
                continue
            out[name] += lists
            refs[name] += [self.sf.node_text(o) for o in ops if o.type == "identifier" and self.sf.node_text(o) != name]
            rts[name] += [(self.sf.node_text(o)[:-5], o) for o in rops]
        self._mlists = (out, refs)
        self._mlist_routers = rts
        return self._mlists

    def _django_nested_lists(self):
        """Every list in this file that an include() mounts -> a router local of its own (a list variable's
        local is its name; all the lists it is built from belong to it), plus the lists another module imports
        and mounts."""
        sf, nested = self.sf, {}
        lists, refs = self._module_lists()
        rts, done = getattr(self, "_mlist_routers", {}), set()
        self._mlist_done = done

        def register(name, nodes):
            done.add(name)
            for node in nodes:
                if node.id not in nested:
                    nested[node.id] = name
            at = nodes[0] if nodes else (rts.get(name) or [(None, None)])[0][1]
            if at is not None:
                self.facts.add("router", DET, _ev(sf, sf.line(at)), file=sf.path, local=name, own_prefix="", root=False)
            for other in refs.get(name, ()):                       # other_patterns + [...]: other's routes too
                if other in lists and other not in done and (lists[other] and lists[other][0].id not in nested or rts.get(other)):
                    register(other, lists[other])
                if other in lists:
                    self.facts.add("router_mount", DET, _ev(sf, sf.line(nodes[0]) if nodes else 1), file=sf.path, parent=name, prefix="", child_file=sf.path, child_local=other)
        for name in sorted(n for (f, n) in self.repo.imported_url_lists if f == sf.path):
            if name in lists and name not in done and (lists[name] and lists[name][0].id not in nested or rts.get(name)):
                register(name, lists[name])
        for n in walk(sf.tree.root_node):
            if n.type != "call" or sf.node_text(n.child_by_field_name("function")) not in ("include", "urls.include"):
                continue
            arg = self._include_arg(n)
            name = None
            if arg is not None and arg.type == "identifier" and sf.node_text(arg) in lists:
                name = sf.node_text(arg)
                if name not in done and (lists[name] and lists[name][0].id not in nested or rts.get(name)):
                    register(name, lists[name])
                continue
            if arg is not None and arg.type == "list" and arg.id not in nested:
                local = f"urlpatterns@{sf.line(arg)}:{arg.start_point[1]}"
                nested[arg.id] = local
                self.facts.add("router", DET, _ev(sf, sf.line(arg)), file=sf.path, local=local, own_prefix="", root=False)
        return nested

    def _django_owner_list(self, n, nested):
        """The router local of the innermost included list that holds this path() call, else urlpatterns."""
        p = n.parent
        while p is not None:
            if p.type == "list" and p.id in nested:
                return nested[p.id]
            p = p.parent
        return "urlpatterns"

    def _node_at_line(self, line):
        for n in walk(self.sf.tree.root_node):
            if n.type == "call" and self.sf.line(n) == line:
                return n
        return self.sf.tree.root_node

    # ------------------------------------------------------------------ calls
    def _enclosing(self, node):
        p = node.parent
        while p is not None and p.type != "function_definition":
            p = p.parent
        return p

    def _fn_text(self, node):
        fn = self._enclosing(node)
        if fn is None:
            return "", ""
        key = fn.start_byte
        if key not in self.func_cache:
            pn = fn.child_by_field_name("parameters")
            self.func_cache[key] = (self.sf.node_text(fn), self.sf.node_text(pn) if pn is not None else "")
        return self.func_cache[key]

    def _models_in(self, text):
        return [m for m in dict.fromkeys(re.findall(r"\b([A-Z]\w*)\b", text or "")) if m in self.models]

    def _models_for_args(self, node, argtext):
        """Model classes a session call touches: named in the arguments, or reachable through the
        arguments' variables (assignment in the same function, parameter annotation, dependency alias)."""
        hits = self._models_in(argtext)
        if hits:
            return hits
        body, params = self._fn_text(node)
        out = []
        for var in dict.fromkeys(re.findall(r"\b([a-z_]\w*)\b", argtext or "")):
            for m in re.finditer(r"^\s*" + re.escape(var) + r"\s*(?::\s*[\w.\[\] |]+)?=\s*", body, re.M):
                rhs = _balanced(body, m.end())
                found = self._models_in(rhs)
                call = re.match(r"\s*(?:await\s+)?([\w.]+)\(", rhs)
                if not found and call:
                    found = self._returned_models(call.group(1))
                out += found
            pm = re.search(r"\b" + re.escape(var) + r"\s*:\s*(?:(?:[\w.]+\.)?Annotated\[\s*)?([\w.]+)", params)
            if pm:
                t = pm.group(1).split(".")[-1]
                if t in self.models:
                    out.append(t)
                elif t in self.repo.dep_alias and self.repo.dep_alias[t][1] in self.models:
                    out.append(self.repo.dep_alias[t][1])
        if not out:
            out = self._own_models(node, argtext, body)
        return list(dict.fromkeys(out))

    def _model_defines(self, model, method):
        """True when the model class or one of its repository base classes defines `method`."""
        repo, C = self.repo, self.idx.classes.classes
        todo, seen = [(self.models[model][1], model)], set()
        while todo:
            key = todo.pop(0)
            if key in seen or key not in C or key[0] not in self.idx.files:
                continue
            seen.add(key)
            info = C[key]
            body = "\n".join(self.idx.files[key[0]].lines[info["start"] - 1:info["end"]])
            if re.search(r"^[ \t]+(?:async\s+)?def\s+" + re.escape(method) + r"\s*\(", body, re.M):
                return True
            todo += [k for k in (repo.resolve_base(key[0], b) for b, _g in info["bases"]) if k]
        return model_class_defines(repo, model, method)   # inherited from Flask-SQLAlchemy's model_class

    def _own_models(self, node, argtext, body):
        """Inside a model's own method: `session.add(self)`, `select(cls)`, `self.<relationship>.select()`.
        `self` and `cls` are the enclosing model, or for a mixin every model that inherits it; a relationship
        attribute is the model it points to."""
        sf, repo, C = self.sf, self.repo, self.idx.classes
        cls = C.class_at(sf.path, sf.line(node))
        if not cls:
            return []
        if cls in self.models and self.models[cls][1] == sf.path:
            owners = [cls]
        else:
            owners = sorted(m for m, v in self.models.items()
                            if any((b[0] if isinstance(b, (tuple, list)) else b).split(".")[-1] == cls for b in C.classes.get((v[1], m), {}).get("bases", ())))
        if len(owners) != 1:
            return []      # a mixin or abstract base shared by several models: `self` is whichever model the caller holds
        exprs = [argtext or ""]
        for var in dict.fromkeys(re.findall(r"\b([a-z_]\w*)\b", argtext or "")):
            for m in re.finditer(r"^\s*" + re.escape(var) + r"\s*(?::\s*[\w.\[\] |]+)?=\s*", body, re.M):
                exprs.append(_balanced(body, m.end()))
        text = " ".join(exprs)
        out = []
        for rel in re.findall(r"\bself\.(\w+)\.select\(", text):
            for o in owners:
                v = self.models[o]
                cbody = "\n".join(self.idx.files[v[1]].lines[v[2] - 1:v[3]])
                rm = re.search(r"^\s*" + re.escape(rel) + r"\s*:\s*[\w.]*Mapped\[\s*(?:[Ll]ist\[\s*)?['\"]?(\w+)", cbody, re.M)
                if rm and rm.group(1) in self.models:
                    out.append(rm.group(1))
        if out:
            return out
        if re.search(r"(?<![\w.])(self|cls)\b(?!\s*\.)", text):
            return owners
        return []

    def _returned_models(self, fname):
        """Models named in the return annotation of a function defined here or imported: def f(...) -> User | None."""
        sf, idx = self.sf, self.idx
        head, name = fname.split(".")[0], fname.split(".")[-1]
        texts = [sf.text]
        if head in sf.bindings:
            tfile, _sym = idx.resolve_symbol(sf, sf.bindings[head])
            if tfile and tfile in idx.files:
                texts.append(idx.files[tfile].text)
        for t in texts:
            m = re.search(r"^\s*(?:async\s+)?def\s+" + re.escape(name) + r"\s*\((?:[^()]|\([^()]*\))*\)\s*->\s*([^:\n]+):", t, re.M)
            if m:
                return [x for x in re.findall(r"\b([A-Z]\w*)\b", m.group(1)) if x in self.models]
        return []

    def _is_session(self, node, recv):
        """An SQLAlchemy/SQLModel session receiver: a session-like name (SESSION_RX); a local name
        annotated Session/AsyncSession (directly or through an Annotated[..., Depends()] alias),
        assigned from a session factory (SessionLocal(), Session(engine), async_session()) or bound
        by `with <factory>() as name`; or `self.<attr>` set from such a name or factory in its class."""
        if re.search(r"(^|\.)request\.session$", recv):
            return False                 # Django's request.session is a dict-like session store, not an ORM session
        if SESSION_RX.search(recv):
            return True
        m = re.match(r"^(?:(self)\.)?(\w+)$", recv)
        if not m:
            return False
        scope = self._enclosing_class(node) if m.group(1) else self._enclosing(node)
        key = (scope.start_byte if scope is not None else -1, recv)
        if key not in self.session_cache:
            if m.group(1):
                ctext = self.sf.node_text(scope) if scope is not None else ""
                src = re.search(r"\bself\." + m.group(2) + r"\s*(?::[^=\n]+)?=\s*(\w+)\s*$", ctext, re.M)
                ok = bool(re.search(r"\bself\." + m.group(2) + r"\s*(?::[^=\n]+)?=\s*" + SESSION_CTOR, ctext)) or \
                    bool(re.search(r"^\s*" + m.group(2) + r"\s*:\s*(?:(?:[\w.]+\.)?Annotated\[\s*)?(?:[\w.]+\.)?(" + "|".join(SESSION_TYPES) + r")\b", ctext, re.M)) or \
                    bool(src and self._session_text(ctext, ctext, src.group(1)))
            else:
                body, params = self._fn_text(node)
                ok = self._session_text(body, params, m.group(2)) or self._session_text(
                    "\n".join(l for l in self.sf.text.splitlines() if l[:1] not in (" ", "\t")), "", m.group(2))
            self.session_cache[key] = ok
        return self.session_cache[key]

    def _celery_publish(self, n, parts, op):
        """task.delay() / task.apply_async() / app.send_task() / self.retry() in a bound task publish a message to
        the Celery broker's default queue."""
        cfg = _celery_config(self.repo)
        if not cfg:
            return False
        if op == "retry":
            fn = self._enclosing(n)
            dec = fn.parent if fn is not None and fn.parent is not None and fn.parent.type == "decorated_definition" else None
            if parts[0] != "self" or dec is None or not re.search(r"@(?:\w+\.)?(?:shared_task|task)\([^)]*\bbind\s*=\s*True", self.sf.node_text(dec)):
                return False
        elif op != "send_task" and parts[-2] not in self.repo.celery_tasks:
            return False
        routes = self.repo._celery_routes
        if op == "send_task":                # app.send_task("pkg.tasks.name"): routed by that name like any task
            args = n.child_by_field_name("arguments")
            first = _lit(self.sf.node_text(args.named_children[0])) if args is not None and args.named_child_count else None
            key = self.repo._celery_task_names.get(first) if first else None
            queue = (routes.get(key) if key else None) or (_celery_route(self.repo._celery_route_patterns, first) if first else None) or cfg[1]
        elif op == "retry":                  # a retry is republished to the task's own queue
            fn = self._enclosing(n)
            fname = fn.child_by_field_name("name") if fn is not None else None
            queue = routes.get((self.sf.path, self.sf.node_text(fname)), cfg[1]) if fname is not None else cfg[1]
        else:                                # task.delay(): the task the receiver names, through this file's imports
            key = self._celery_task_key(parts[:-1])
            if key:
                queue = routes.get(key, cfg[1])
            else:                            # unresolved: a route only when every task of that name has the same one
                qs = {routes.get(k, cfg[1]) for k in routes if k[1] == parts[-2]} | ({cfg[1]} if any(
                    v[1] == parts[-2] and v not in routes for v in self.repo._celery_task_names.values()) else set())
                queue = qs.pop() if len(qs) == 1 else cfg[1]
        am = re.search(r"\bqueue\s*=\s*['\"]([\w.:-]+)['\"]", self.sf.node_text(n)) if op in ("apply_async", "send_task", "retry") else None
        if am:                               # apply_async(queue="q") overrides the routing
            queue = am.group(1)
            self.facts.add("store_access", DET, self.ev(n), file=self.sf.path, technology=cfg[0], operation="model_definition", logical_name=queue)
        self._emit_store(n, cfg[0], "write", queue, op)
        return True

    def _celery_task_key(self, recv):
        """(file, function) of the task a receiver (`sync`, `tasks.sync`) names: defined here or imported."""
        sf, name = self.sf, recv[-1]
        if len(recv) == 1 and (sf.path, name) in self.repo._celery_task_names.values():
            return (sf.path, name)
        head = recv[0]
        if head in sf.bindings:
            tf, sym = self.idx.resolve_symbol(sf, sf.bindings[head])
            if tf:
                return (tf, name if len(recv) > 1 or not sym else sym)
        return None

    def _attr_literal(self, node, expr):
        """String literal bound to `self.NAME` / `cls.NAME` (the enclosing class or a repository base),
        `Class.NAME`, or a module-level `NAME` of this file; None when it is not one literal."""
        m = re.fullmatch(r"(?:(\w+)\.)?([A-Za-z_]\w*)", (expr or "").strip())
        if not m:
            return None
        qual, name = m.groups()
        rx = re.compile(r"^[ \t]*" + re.escape(name) + r"\s*(?::[^=\n]+)?=\s*[rbu]{0,2}(['\"])([^'\"\n]*)\1\s*(?:#.*)?$", re.M)
        if qual is None:
            v = re.escape(name)
            local = re.compile(r"^[ \t]*(?:" + v + r"\s*(?::[^=\n]+)?(?:[-+*/|&%]|//|\*\*)?=(?!=)|(?:[\w.]+\s*,\s*)*" + v + r"\s*(?:,\s*[\w.]+\s*)*=(?!=)|(?:async\s+)?for\s+[^\n]*\b" + v + r"\b[^\n]*\bin\b)|"
                               r"\bas\s+" + v + r"\b|\b" + v + r"\s*:=|^[ \t]*(?:import|from)\b[^\n]*\b" + v + r"\b", re.M)
            p = node.parent
            while p is not None:                 # a local binding (or parameter) of an enclosing function shadows the module name
                if p.type in ("function_definition", "lambda"):
                    pn = p.child_by_field_name("parameters")
                    if pn is not None and re.search(r"(?<![\w.=])" + v + r"\b(?!\s*\.)", self.sf.node_text(pn)):
                        return None
                    body = p.child_by_field_name("body")
                    btext = self.sf.node_text(body) if body is not None else ""
                    if local.search(btext) and not re.search(r"^[ \t]*global\b[^\n]*\b" + v + r"\b", btext, re.M):
                        return None
                p = p.parent
            vals = {v for _q, v in rx.findall("\n".join(l for l in self.sf.lines if not l[:1].isspace()))}
            return vals.pop() if len(vals) == 1 else None
        if qual in ("self", "cls"):
            c = self._enclosing_class(node)
            cn = c.child_by_field_name("name") if c is not None else None
            mro = self._class_mro(self.sf.path, self.sf.node_text(cn)) if cn is not None else []
        else:
            hit = self._view_class(qual)
            mro = self._class_mro(hit[0], hit[1]) if hit else []
        for cf, ccls in mro:
            ci = self.idx.classes.classes[(cf, ccls)]
            lines = self.idx.files[cf].lines[ci["start"]:ci["end"]]
            ind = min((len(l) - len(l.lstrip()) for l in lines if l.strip()), default=0)
            vals = {v for _q, v in rx.findall("\n".join(l for l in lines if len(l) - len(l.lstrip()) == ind))}     # class-body level only
            if vals:
                return vals.pop() if len(vals) == 1 else None
        return None

    def _enclosing_class(self, node):
        p = node.parent
        while p is not None and p.type != "class_definition":
            p = p.parent
        return p

    def _session_text(self, body, params, name):
        """`name` is a session in this code: annotated with a session type, or bound from a factory."""
        v = re.escape(name)
        for pm in re.finditer(r"\b" + v + r"\s*:\s*(?:(?:[\w.]+\.)?Annotated\[\s*)?([\w.]+)", params):
            t = pm.group(1).split(".")[-1]
            if t in SESSION_TYPES or (t in self.repo.dep_alias and self.repo.dep_alias[t][1] in SESSION_TYPES):
                return True
        return bool(re.search(r"^[ \t]*" + v + r"\s*(?::[^=\n]+)?=\s*" + SESSION_CTOR, body, re.M) or
                    re.search(r"\bwith\s+" + SESSION_CTOR + r"[^\n]*?\)(?:\.begin\(\))?\s+as\s+" + v + r"\b", body))

    def _mongo_alias(self, lt, rt, right, root):
        if right.type == "call" and root in self.sf.bindings and _callee_is_class(rt):
            self.mongo_level[lt] = 0                     # MongoClient(...), AsyncIOMotorClient(...), PyMongo(app)
            return
        nroot, steps, whole = _mongo_nav(rt)
        if not whole or nroot not in self.mongo_level:
            return
        level = self.mongo_level[nroot] + len(steps)
        self.mongo_level[lt] = min(level, 2)
        if level >= 2:
            self.mongo_coll[lt] = steps[-1] if steps else self.mongo_coll.get(nroot)

    def _mongo_collection(self, n, root, members):
        """Collection a pymongo/motor call reaches: from the receiver's literal subscripts, get_collection
        arguments and attributes, or from the collection alias it is called on."""
        fnode = n.child_by_field_name("function")
        obj = fnode.child_by_field_name("object") if fnode is not None and fnode.type == "attribute" else None
        nroot, steps, _whole = _mongo_nav(self.sf.node_text(obj) if obj is not None else "")
        if nroot is not None and nroot in self.mongo_level:
            level = self.mongo_level[nroot] + len(steps)
            if level >= 2:
                return steps[2 - self.mongo_level[nroot] - 1] if steps and self.mongo_level[nroot] < 2 else self.mongo_coll.get(nroot)
            return None
        if len(members) >= 2 and members[-2] not in ("db", "client"):
            return members[-2]
        if steps and nroot in ("db", "database", "mongo_db"):
            return steps[0]
        return None

    def _emit_store(self, node, tech, operation, logical, method):
        self.facts.add("store_access", DET, self.ev(node), file=self.sf.path, technology=tech, operation=operation, logical_name=logical, method=method)

    def _call(self, n):
        sf, facts, repo = self.sf, self.facts, self.repo
        fnode = n.child_by_field_name("function"); args = n.child_by_field_name("arguments")
        if fnode is None or args is None:
            return
        ftxt = re.sub(r"\s+", "", sf.node_text(fnode))
        argtext = sf.node_text(args)[1:-1]
        nargs = args.named_children
        parts = _chain(ftxt)
        if not parts:
            return
        root = next((".".join(parts[:k]) for k in (3, 2) if ".".join(parts[:k]) in self.local_store or ".".join(parts[:k]) in self.local_sdk), parts[0])
        members = parts[len(root.split(".")):]
        op = members[-1] if members else None
        recv = ".".join(parts[:-1])
        # ---- routing calls
        if op == "register_blueprint" and nargs:
            self._mount(n, recv.split(".")[-1], sf.node_text(nargs[0]), repo.const(_kwarg(argtext, "url_prefix")) or "")
            return
        if op == "include_router" and nargs:
            child_expr = _kwarg(argtext, "router") if nargs[0].type == "keyword_argument" else sf.node_text(nargs[0])
            if child_expr:
                child = self._mount(n, recv.split(".")[-1], child_expr, repo.const(_kwarg(argtext, "prefix")) or "")
                if child:
                    # the dependencies guard the router that was mounted: same (file, local) as the router_mount
                    self._deps_controls(n, argtext, "router", child)
            return
        if op in ("before_request", "before_app_request") and len(nargs) == 1 and recv:
            arg = nargs[0]
            kind, cond, hname = None, False, sf.node_text(arg).split("(")[0].split(".")[-1]
            if arg.type == "call":              # bp.before_request(login_required(lambda: None))
                kind = classify_control(hname)
            elif arg.type in ("identifier", "attribute"):
                h = self._fn_named(hname, n) if arg.type == "identifier" else None
                other = self._hook_in_repo(sf.node_text(arg)) if h is None else None
                if h is not None:
                    kind, cond = self._hook_guard(h, self._decorators_of(h))
                elif other is not None:         # imported from the repository: judged by its body, like a local hook
                    kind, cond = other[0]._hook_guard(other[1], other[0]._decorators_of(other[1]))
                elif arg.type == "identifier" and arg.type and sf.node_text(arg) in sf.bindings or arg.type == "attribute":
                    kind = classify_control(hname)   # a guard from a library: classified by name, like any middleware
            if kind in BLOCKING_KINDS or kind == "csrf":
                self._hook_control(n, recv, op == "before_app_request", hname, kind, cond)
            return
        if op == "add_middleware" and nargs:
            mw = sf.node_text(nargs[0])
            kind = classify_control(mw)
            if kind:
                facts.add("control", DET, self.ev(n), file=sf.path, control_kind=kind, name=mw[:60], scope="router", router=recv.split(".")[-1], ordered=False)
            if "CORS" in mw and re.search(r"allow_origins\s*=\s*\[\s*['\"]\*['\"]", argtext):
                facts.add("weakness", DET, self.ev(n), file=sf.path, weakness_kind="permissive_cors", name="CORSMiddleware allow_origins=['*']")
            return
        if ftxt in ("CORS", "cors.init_app") and nargs:
            if not re.search(r"\b(origins|resources)\s*=", argtext) or re.search(r"origins\s*=\s*['\"]\*['\"]", argtext):
                facts.add("weakness", DET, self.ev(n), file=sf.path, weakness_kind="permissive_cors", name="flask-cors with all origins")
            return
        if op == "add_namespace" and nargs and nargs[0].type in ("identifier", "attribute"):
            # flask-restx: the path given here, else the namespace's own path, prefixes its resources
            path = _kwarg(argtext, "path") or (sf.node_text(nargs[1]) if len(nargs) > 1 and nargs[1].type != "keyword_argument" else None)
            self._mount(n, recv.split(".")[-1], sf.node_text(nargs[0]), repo.const(path) if path else None)
            return
        if op == "init_app" and nargs and recv.split(".")[-1] in self.rest_apis():
            self._mount(n, sf.node_text(nargs[0]).split(".")[-1], recv.split(".")[-1], "")      # api = Api(); api.init_app(app)
            return
        if op == "add_resource" and len(nargs) >= 2:
            view = sf.node_text(nargs[0])
            paths = [p for a in nargs[1:] if a.type != "keyword_argument" for p in [repo.const(sf.node_text(a))] if p is not None]
            hit = self._view_class(view)
            if paths and hit:
                self._emit_resource(n, self.ev(n), paths, recv.split(".")[-1], hit[0], hit[1])
            return
        if op == "add_url_rule" and len(nargs) >= 2:
            path = _lit(sf.node_text(nargs[0]))
            view = _kwarg(argtext, "view_func") or (sf.node_text(nargs[2]) if len(nargs) > 2 else None)
            if path is not None and view:
                ref = re.sub(r"\.as_view\(.*$", "", view, flags=re.S)
                hit = self._view_class(ref) if ".as_view(" in view else None
                if hit:                                         # MethodView / View class: one entry point per verb it defines
                    self._emit_resource(n, self.ev(n), [path], recv.split(".")[-1], hit[0], hit[1])
                else:
                    rfile, rlocal = self.router_key(recv.split(".")[-1])
                    facts.add("entry_point", DET, self.ev(n), file=sf.path, protocol="http", method="ANY", path=path, router=rlocal, router_file=rfile, route_controls=[], handler_ref=ref[:120])
            return
        if (op == "run" and recv.split(".")[-1] in self.routers) or ftxt == "uvicorn.run":
            facts.add("listener", DET, self.ev(n), file=sf.path, port=(_kwarg(argtext, "port") or "?")[:40], tls=bool(re.search(r"ssl_(context|keyfile|certfile)", argtext)))
            if re.search(r"\bdebug\s*=\s*True", argtext):
                facts.add("weakness", DET, self.ev(n), file=sf.path, weakness_kind="debug_mode_enabled", name="debug=True on the application server")
            return
        # ---- secrets
        if ftxt in ("os.getenv", "os.environ.get", "environ.get", "getenv", "config", "env", "env.str") and nargs and nargs[0].type == "string":
            name = _lit(sf.node_text(nargs[0])) or ""
            if is_secret_name(name):
                facts.add("config_value", DET, self.ev(n), file=sf.path, name=name, data_class="secret")
            return
        # ---- gRPC
        if ftxt in ("grpc.insecure_channel", "grpc.secure_channel", "grpc.aio.insecure_channel", "grpc.aio.secure_channel"):
            a0 = sf.node_text(nargs[0]) if nargs else ""
            addr = _lit(a0)
            if addr is None:
                m = re.search(r"['\"]([A-Z0-9_]+)['\"]", a0) if re.search(r"(environ|getenv)", a0) else None
                addr = ("env:" + m.group(1)) if m else ("env:" + self.env_of_var[a0] if a0 in self.env_of_var else None)
            lead = re.match(r"\s*[rf]?['\"]([^'\"]+)['\"]\s*\+", a0)
            if addr is None and lead and is_local(lead.group(1).split(":")[0]):
                return              # 'localhost:' + port: a local test client
            if addr is None:
                addr = "variable:" + a0[:40]
            host = addr if addr.startswith(("env:", "variable:")) else (addr[1:addr.index("]")] if addr.startswith("[") and "]" in addr else addr.split(":")[0])
            if not is_local(host):
                facts.add("outbound_call", DET, self.ev(n), file=sf.path, protocol="grpc", operation="grpc channel", sdk_service=None, host=host, entity_kind="system", package="grpc", insecure="insecure" in ftxt)
                if "insecure" in ftxt:
                    facts.add("weakness", DET, self.ev(n), file=sf.path, weakness_kind="unencrypted_transport", name="grpc.insecure_channel")
            return
        m = re.match(r"^(?:\w+\.)*add_(\w+)Servicer_to_server$", ftxt)
        if m:
            facts.add("entry_point", DET, self.ev(n), file=sf.path, protocol="grpc", method="grpc", path=grpc_service_name(m.group(1)), router="<grpc>", handler_scope="file")
            return
        if op == "add_insecure_port" or op == "add_secure_port":
            facts.add("listener", DET, self.ev(n), file=sf.path, port=sf.node_text(nargs[0])[:40] if nargs else "?", tls=op == "add_secure_port")
            return
        if "verify=False" in argtext.replace(" ", ""):
            facts.add("weakness", DET, self.ev(n), file=sf.path, weakness_kind="tls_verification_disabled", name="verify=False")
        # ---- outbound HTTP
        if (root in self.local_http or ftxt.startswith(("requests.", "httpx.", "urllib.request.urlopen"))) and (op in HTTP_VERBS + ("request", "urlopen", "stream", "send") or root == ftxt):
            a0 = nargs[1] if op == "request" and len(nargs) > 1 else (nargs[0] if nargs else None)
            raw = sf.node_text(a0) if a0 is not None else ""
            m = re.search(r"['\"](https?)://([A-Za-z0-9.-]+)", raw)
            host, scheme = (m.group(2).lower(), m.group(1)) if m else (None, None)
            if host is None:
                lit = _lit(raw)
                if lit is not None and lit.startswith("/"):
                    if root not in self.http_base:
                        return
                    scheme, host = self.http_base[root]
                if host is None:                    # self.URL / cls.URL / Class.URL / URL bound to a string literal, also as the
                    # leading part of the URL: f"{self.URL}/x", self.URL + "/x", "{}/x".format(self.URL), urljoin(self.URL, "x")
                    lead = re.match(r"\s*[rR]?[fF][rR]?(['\"]{1,3})\{\s*([\w.]+)\s*\}", raw) or re.match(r"\s*()([\w.]+)\s*\+", raw) \
                        or re.match(r"\s*[rbu]?(['\"]{1,3})\{0?\}[^'\"]*\1\s*\.\s*format\(\s*([\w.]+)\s*[,)]", raw) \
                        or re.match(r"\s*(?:[\w.]+\.)?urljoin()\(\s*([\w.]+)\s*,", raw)
                    m = re.search(r"^(https?)://([A-Za-z0-9.-]+)", self._attr_literal(n, lead.group(2) if lead and lead.group(2) else raw) or "")
                    if m:
                        host, scheme = m.group(2).lower(), m.group(1)
                if host is None:
                    var = next((v for v in re.findall(r"\b([A-Za-z_]\w*)\b", raw) if v in self.env_of_var), None)
                    host = ("env:" + self.env_of_var[var]) if var else "variable:" + raw[:40]
            resolved = not host.startswith(("env:", "variable:"))
            facts.add("outbound_call", DET, self.ev(n), file=sf.path, protocol=scheme if resolved else "unknown", operation=op or "request", sdk_service=None, host=host, entity_kind="system", package=sf.bindings.get(root, root).split(":")[0])
            if scheme == "http" and resolved and not is_local(host):
                facts.add("weakness", DET, self.ev(n), file=sf.path, weakness_kind="unencrypted_transport", name=f"plain http:// to {host}")
            return
        # ---- SDK usage
        if root in self.local_sdk and members:
            sdk = self.local_sdk[root]
            name, host, kind = SDK_PKGS[sdk]
            name = self.sdk_service.get(root, name)
            if sdk in ("boto3", "botocore") and members[0] in ("client", "resource") and nargs and nargs[0].type == "string":
                svc = _lit(sf.node_text(nargs[0]))
                if svc in ("s3", "dynamodb", "sqs"):
                    facts.add("store_access", DET, self.ev(n), file=sf.path, technology=svc, operation="client_init", package="boto3")
                    return
                name = f"AWS {svc.upper()}"
            chained = re.match(r"^\w+\.(?:client|resource)\(['\"]([\w-]+)['\"]", ftxt) if sdk in ("boto3", "botocore") and len(members) > 1 else None
            if chained:                                 # boto3.client("s3").put_object(...): a call on the client just built
                if chained.group(1) in ("s3", "dynamodb", "sqs"):
                    self._emit_store(n, chained.group(1), "write" if WRITE_RX.match(op) or op.startswith(("put", "upload", "delete", "send")) else "read", None, op)
                    return
                name = f"AWS {chained.group(1).upper()}"
            facts.add("outbound_call", DET, self.ev(n), file=sf.path, protocol="smtp" if "SMTP" in name else "https", operation=".".join(members)[:60], sdk_service=name, host=host, entity_kind=kind, package=sdk)
            return
        if op == "send" and re.search(r"(^|\.)mail$", recv) and any(s.startswith("flask_mail") for s in self.specs | {sp for f in repo.files for sp in [v.split(":")[0] for v in f.bindings.values()]}):
            facts.add("outbound_call", DET, self.ev(n), file=sf.path, protocol="smtp", operation="send", sdk_service="SMTP mail relay", host=None, entity_kind="system", package="flask_mail")
            return
        # ---- data stores
        self._store_call(n, ftxt, parts, root, members, op, recv, argtext, nargs)

    # ------------------------------------------------------------------ Flask-RESTful / RESTX / smorest resources and MethodView
    def _rest_router(self, n, lt, cname, right, args):
        """Api(app_or_blueprint, prefix=..., decorators=[...]) serves its resources under that object;
        a RESTX Namespace is a router whose path is applied where add_namespace() mounts it."""
        sf, facts, repo = self.sf, self.facts, self.repo
        self.routers[lt] = "restful" if cname == "Api" else True
        if cname == "Namespace":
            facts.add("router", DET, self.ev(n), file=sf.path, local=lt, own_prefix="", root=False)
            return
        facts.add("router", DET, self.ev(n), file=sf.path, local=lt, own_prefix=repo.const(_kwarg(args, "prefix")) or "", root=False)
        an = right.child_by_field_name("arguments")
        pos = [a for a in (an.named_children if an is not None else []) if a.type in ("identifier", "attribute")]
        target = sf.node_text(pos[0]) if pos else _kwarg(args, "app")
        if target and re.match(r"^[\w.]+$", target):
            self._mount(n, target.split(".")[-1], lt, "")
        for d in re.findall(r"[\w.]+(?:\([^()]*\))?", (_kwarg_nested(args, "decorators") or "").strip("[]()")):    # wraps every resource
            name = d.split("(")[0]
            kind = classify_control(name.split(".")[-1], d[len(name):].strip("()"))
            if kind:
                facts.add("control", DET, self.ev(n), file=sf.path, control_kind=kind, name=name[:60], scope="router", router=lt, router_file=sf.path, ordered=False)

    def rest_apis(self):
        """Names bound to a Flask-RESTful / RESTX / smorest Api here: built in this file or imported from a file that builds one."""
        if not hasattr(self, "_rest_apis"):
            out = {l for l, v in self.routers.items() if v == "restful"}
            for local, spec in sorted(self.sf.bindings.items()):
                f, sym = self.idx.resolve_symbol(self.sf, spec)
                if f and f in self.idx.files and sym and re.search(r"^\s*" + re.escape(sym) + r"\s*=\s*(?:\w+\.)*Api\(", self.idx.files[f].text, re.M):
                    out.add(local)
            self._rest_apis = out
        return self._rest_apis | {l for l, v in self.routers.items() if v == "restful"}

    def _class_node(self, f, cls):
        info = self.idx.classes.classes.get((f, cls))
        csf = self.idx.files.get(f)
        if info is None or csf is None:
            return None
        return next((c for c in walk(csf.tree.root_node) if c.type == "class_definition" and csf.line(c) == info["start"]
                     and csf.node_text(c.child_by_field_name("name")) == cls), None)

    def _class_mro(self, f, cls, depth=0, seen=None):
        """[(file, class)] for a class and its base classes declared in the repository, most derived first."""
        seen = set() if seen is None else seen
        if (f, cls) in seen or depth > 6 or (f, cls) not in self.idx.classes.classes:
            return []
        seen.add((f, cls))
        out = [(f, cls)]
        for b, _g in self.idx.classes.classes[(f, cls)]["bases"]:
            hit = self.repo.resolve_base(f, b)
            if hit:
                out += self._class_mro(hit[0], hit[1], depth + 1, seen)
        return out

    def _class_members(self, f, cls):
        """(methods defined directly in the class body, {attribute: {verb or '*': [(decorator text, line)]}})
        for `method_decorators` (Flask-RESTful) and `decorators` (MethodView, RESTX) class attributes."""
        node = self._class_node(f, cls)
        csf = self.idx.files[f]
        methods, decos = {}, {}
        body = node.child_by_field_name("body") if node is not None else None
        for st in (body.named_children if body is not None else ()):
            d = st.child_by_field_name("definition") if st.type == "decorated_definition" else st
            if d is not None and d.type == "function_definition":
                methods[csf.node_text(d.child_by_field_name("name"))] = csf.line(d)
            a = st.named_children[0] if st.type == "expression_statement" and st.named_children else None
            if a is None or a.type != "assignment" or a.child_by_field_name("right") is None:
                continue
            attr = csf.node_text(a.child_by_field_name("left"))
            if attr not in ("method_decorators", "decorators"):
                continue
            right = a.child_by_field_name("right")
            items = lambda v: v.named_children if v.type in ("list", "tuple", "set") else [v]
            mine = decos.setdefault(attr, {})
            if right.type == "dictionary":           # {'get': [login_required], 'post': admin_required}
                for pair in (x for x in right.named_children if x.type == "pair"):
                    verb = (_lit(csf.node_text(pair.child_by_field_name("key"))) or "").lower()
                    mine.setdefault(verb, []).extend((csf.node_text(x), csf.line(x)) for x in items(pair.child_by_field_name("value")))
            else:
                mine.setdefault("*", []).extend((csf.node_text(x), csf.line(x)) for x in items(right))
        return methods, decos

    def _resource_verbs(self, f, cls):
        """({verb: (handler file, Class.verb)}, {verb or '*': [control ids]}) for a class-based resource or
        MethodView: verbs the class or a repository base defines, controls from the most derived
        `method_decorators` / `decorators` (a class attribute shadows the inherited one)."""
        verbs, ctl, seen_attr = {}, {}, set()
        for cf, ccls in self._class_mro(f, cls):
            methods, decos = self._class_members(cf, ccls)
            for meth in HTTP_VERBS:
                if meth in methods:
                    verbs.setdefault(meth, (cf, f"{ccls}.{meth}"))
            for attr, by_verb in sorted(decos.items()):
                if attr in seen_attr:
                    continue
                seen_attr.add(attr)
                for verb, ds in sorted(by_verb.items()):
                    for text, line in ds:
                        name = text.split("(")[0]
                        kind = classify_control(name.split(".")[-1], text[len(name):].strip("()"))
                        if kind:
                            ctl.setdefault(verb, []).append(self.facts.add("control", DET, _ev(self.idx.files[cf], line), file=cf, control_kind=kind, name=name[:60], scope="route"))
        return verbs, ctl

    def _emit_resource(self, node, ev, paths, local, f, cls, extra_controls=()):
        """One entry point per path and per HTTP verb of a class-based resource; ANY on the class when it defines none."""
        rfile, rlocal = self.router_key(local)
        verbs, ctl = self._resource_verbs(f, cls)
        for path in paths:
            if not verbs:
                self.facts.add("entry_point", DET, ev, file=self.sf.path, protocol="http", method="ANY", path=path, router=rlocal, router_file=rfile,
                               route_controls=list(extra_controls) + ctl.get("*", []), handler_scope="class", handler_file=f, handler_class=cls)
            for meth, (hf, hsym) in sorted(verbs.items(), key=lambda kv: HTTP_VERBS.index(kv[0])):
                self.facts.add("entry_point", DET, ev, file=self.sf.path, protocol="http", method=meth.upper(), path=path, router=rlocal, router_file=rfile,
                               route_controls=list(extra_controls) + ctl.get("*", []) + ctl.get(meth, []), handler_file=hf, handler_symbol=hsym)

    def _class_routes(self, n, cdef):
        """@ns.route(path) / @blp.route(path) / @api.resource(path) on a Resource or MethodView class."""
        sf, facts = self.sf, self.facts
        cls = sf.node_text(cdef.child_by_field_name("name"))
        if (sf.path, cls) not in self.idx.classes.classes:
            return
        routes, class_ctl = [], []
        for d in (c for c in n.children if c.type == "decorator"):
            dt = self._deco_text(d)
            m = re.match(r"^([\w.]+)\.(route|resource)\s*\((.*)\)\s*$", dt, re.S)
            if m and ("." not in m.group(1) or m.group(1).split(".")[-1] in ("bp", "app", "router", "blueprint", "api", "ns", "blp")):
                positional = re.split(r",\s*\w+\s*=", m.group(3))[0]
                paths = [x.group(2) for x in re.finditer(r"(" + STRING_RX + r")(.*?)\1", positional, re.S)]
                if paths:
                    routes.append((m.group(1).split(".")[-1], paths, d))
                continue
            name = dt.split("(")[0]
            kind = classify_control(name.split(".")[-1], dt[len(name):].strip("()"))
            if kind:
                class_ctl.append(facts.add("control", DET, _ev(sf, sf.line(d)), file=sf.path, control_kind=kind, name=name[:60], scope="route"))
        info = self.idx.classes.classes[(sf.path, cls)]
        for local, paths, d in routes:
            self._emit_resource(d, _ev(sf, sf.line(d), info["end"]), paths, local, sf.path, cls, class_ctl)

    def _mount(self, node, parent, child_expr, prefix):
        sf = self.sf
        child_expr = child_expr.strip()
        head = child_expr.split(".")[0]
        if child_expr in self.routers:
            cfile, clocal = sf.path, child_expr
        elif head in sf.bindings:
            cfile, sym = self.idx.resolve_symbol(sf, sf.bindings[head])
            chain = child_expr.split(".")
            clocal = chain[-1] if len(chain) > 1 else (sym or child_expr)
            # `pkg.mod.router`: walk the intermediate modules, then follow re-exports
            # (`from .mod import router as mod_router` in a package __init__)
            for name in chain[1:-1] + [None, None, None]:
                tsf = self.idx.files.get(cfile) if cfile else None
                want = name or clocal
                if tsf is None or want not in tsf.bindings:
                    if name is None:
                        break
                    cfile = self.idx.resolve_symbol(tsf, ".:" + name)[0] if tsf is not None and tsf.path.endswith("__init__.py") else None
                    continue
                f2, s2 = self.idx.resolve_symbol(tsf, tsf.bindings[want])
                if not f2:
                    break
                cfile = f2
                if name is None:
                    clocal = s2 or clocal
        else:
            cfile, clocal = sf.path, child_expr.split(".")[-1]
        if cfile:
            if prefix is None:          # add_namespace(ns) without a path: the namespace's own path
                prefix = self.repo.ns_paths.get((cfile, clocal), "")
            pfile, plocal = self.router_key(parent)
            self.facts.add("router_mount", DET, self.ev(node), file=pfile if pfile != sf.path else sf.path, parent=plocal, prefix=prefix, child_file=cfile, child_local=clocal)
            return cfile, clocal
        return None

    def _store_call(self, n, ftxt, parts, root, members, op, recv, argtext, nargs):
        sf, repo = self.sf, self.repo
        if op in ("delay", "apply_async", "retry", "send_task") and len(parts) >= 2 and self._celery_publish(n, parts, op):
            return
        if parts[-1] in ("get_object_or_404", "get_list_or_404") or parts[-1] in repo.or_404_wrappers and len(parts) == 1:
            # django.shortcuts: get_object_or_404(Model, ...) reads Model (a queryset argument is its own access);
            # a helper that forwards its first parameter to it reads the model its caller passes
            a0 = sf.node_text(nargs[0]) if nargs and nargs[0].type != "keyword_argument" else ""
            mm = re.fullmatch(r"(?:\w+\.)*(\w+)", a0)
            mdl = mm.group(1) if mm and mm.group(1) in self.models else None
            if mm and mdl is None and "." in a0:          # a Manager: Post.objects, Post.published (Model.<manager>)
                segs = a0.split(".")
                mdl = segs[-2] if segs[-2] in self.models else None
            if mdl:
                self._emit_store(n, repo.tech if self.models[mdl][4] == "sql" else "mongodb", "read", self.models[mdl][0], parts[-1])
            return
        if op is None:
            return
        # (a) SQLAlchemy-style sessions
        session_recv = self._is_session(n, recv)
        if session_recv and (op in SESSION_WRITE or op in SESSION_READ or op in SESSION_EXEC):
            models = self._models_for_args(n, argtext)
            if op in SESSION_EXEC:
                raw = argtext
                if not self._models_in(argtext):
                    body, _ = self._fn_text(n)
                    for var in re.findall(r"\b([a-z_]\w*)\b", argtext):
                        for mm in re.finditer(r"^\s*" + re.escape(var) + r"\s*=\s*", body, re.M):
                            raw += " " + _balanced(body, mm.end())
                sqlm = re.search(r"text\(\s*['\"](.+?)['\"]", raw, re.S) or re.search(r"^\s*[rf]?['\"]{1,3}(.+?)['\"]", raw, re.S)
                if sqlm and re.search(r"\b(SELECT|INSERT|UPDATE|DELETE)\b", sqlm.group(1), re.I):
                    self._emit_store(n, repo.tech, sql_operation(sqlm.group(1)), sql_table(sqlm.group(1)), op); return
                operation = "write" if re.search(r"\b(insert|update|delete)\(", raw) else "read"
                models = models or self._models_in(raw)
                if not models and any(orm_info(repo).table_var(self.sf.path, v) for v in
                                      re.findall(r"\b([A-Za-z_]\w*)\.(?:c\.\w|insert\(|update\(|delete\(|select\()", raw)):
                    return      # a statement over a Core table: the ORM walker names the table (py_orm)
            else:
                operation = "write" if op in SESSION_WRITE else "read"
            ecls = self._enclosing_class(n) if not models and re.fullmatch(r"\s*(self|cls)\s*", argtext or "") else None
            ename = ecls.child_by_field_name("name") if ecls is not None else None
            if ename is not None and (self.sf.path, self.sf.node_text(ename)) in orm_info(repo).model_bases():
                return          # a mixin or model_class base of models: the caller's model is written (save()/delete() at the call site)
            for mdl in models or [None]:
                self._emit_store(n, self.models[mdl][4] == "mongodb" and "mongodb" or repo.tech if mdl else repo.tech, operation, self.models[mdl][0] if mdl else None, op)
            return
        # methods on the result of a session call (.filter/.first/.all/.scalars) are not accesses:
        # the session call is, and it was recorded above
        if any(parts[i] in SESSION_READ | SESSION_EXEC | SESSION_WRITE and self._is_session(n, ".".join(parts[:i])) for i in range(1, len(parts) - 1)):
            return
        # (b) Model.query / Model.objects / Model.select() chains and db.first_or_404(select(Model))
        if parts[0] in self.models and len(parts) >= 2:
            if _inner_of_chain(n):
                return              # the enclosing call of the same chain emits one access with the chain's operation
            logical, _f, _s, _e, kind = self.models[parts[0]][:5]
            chain = parts[1:]
            if chain[0] in ("query", "objects", "select", "find", "find_one", "get", "get_or_none", "filter", "create", "insert", "insert_many", "update", "delete", "get_or_create", "bulk_create", "all", "count", "search", "reindex", "aggregate") or op in ("search",):
                write = any(c in ("create", "insert", "insert_many", "update", "delete", "get_or_create", "bulk_create", "update_or_create", "bulk_update", "save", "remove") or c.startswith("create_") for c in chain)
                self._emit_store(n, repo.tech if kind == "sql" else "mongodb", "write" if write else "read", logical, ".".join(chain)[:40])
                return
        if op in ("first_or_404", "get_or_404", "one_or_404", "paginate") and self._models_in(argtext):
            for mdl in self._models_in(argtext):
                self._emit_store(n, repo.tech, "read", self.models[mdl][0], op)
            return
        # (c) instance save()/delete() on a model object (Django, mongoengine)
        if op in ("save", "delete") and len(parts) == 2 and not nargs and any(s.startswith(("django", "mongoengine", "flask_mongoengine", "peewee")) for s in self.specs):
            for mdl in self._models_for_args(n, parts[0]):
                self._emit_store(n, repo.tech if self.models[mdl][4] == "sql" else "mongodb", "write", self.models[mdl][0], op)
            return
        # SQLAlchemy: comment = Comment(..); comment.save() runs a save() the model inherits from a CRUD mixin or
        # abstract base; that method cannot tell which model it holds, so the caller's object names the table.
        # Its arguments (save(commit=True), update(title=..)) do not change that; the model must define the method.
        if op in ("save", "delete", "update") and len(parts) == 2 and parts[0] not in ("self", "cls") and self.models:
            mdls = [m for m in self._models_for_args(n, parts[0]) if self.models[m][4] == "sql" and self._model_defines(m, op)]
            for mdl in mdls:
                self._emit_store(n, repo.tech, "write", self.models[mdl][0], op)
            if mdls:
                return
        # (d) raw drivers and typed clients
        generic = parts[0] in ("db", "cursor", "cur", "conn", "connection", "redis_client", "r", "rdb", "cache", "client", "collection", "mongo", "pool", "engine", "table", "bucket", "vector_store", "vectorstore", "store", "retriever")
        sa_root = sf.bindings.get(root, "").split(":")[0].startswith(("sqlalchemy", "sqlmodel")) or root in ("db", "sa", "sqlalchemy")
        if root in SQL_EXPR_HELPERS or (sa_root and any(p in SQL_STATEMENT_BUILDERS for p in members)):
            return                  # statement construction, not an access: the session call that runs it is
        if members and members[0] in ("insert", "update", "delete", "select") and orm_info(repo).table_var(sf.path, root):
            return                  # a Core Table's statement builder: the ORM walker names the table (py_orm)
        if (root in self.local_store or (generic and root not in self.local_http and (self.store_techs() or self.local_store))) and members and not session_recv:
            if op in ("fetchone", "fetchall", "fetchmany", "commit", "rollback", "close", "cursor", "connect", "ping", "pipeline"):
                return
            if _receiver_is_call(n) and (parts[-2] in ("execute", "executemany") or any(SESSION_RX.search(".".join(parts[:k])) for k in range(1, len(parts) - 1))):
                return              # .all()/.first() on the result of execute() or of a session call: that call is the access
            if not (WRITE_RX.match(op) or READ_RX.match(op) or op in ("execute", "executemany", "fetch", "fetchrow", "fetchval")):
                return
            techs = [t for t in self.store_techs() if t != "sql"]
            tech = self.local_store.get(root) or (techs[0] if len(techs) == 1 else ("sql" if "sql" in self.store_techs() else "unknown"))
            operation = "write" if WRITE_RX.match(op) else "read"
            logical = None
            if op in ("execute", "executemany", "fetch", "fetchrow", "fetchval") and nargs:
                sql = sf.node_text(nargs[0])
                if not re.search(r"\b(SELECT|INSERT|UPDATE|DELETE|CREATE|DROP)\b", sql, re.I):
                    return
                operation = sql_operation(sql); logical = sql_table(sql)
                hit = sql_schema(sql)
                if hit:
                    self.facts.add("schema", DET, self.ev(nargs[0]), file=sf.path, name=hit[0], fields=[{"name": c, "type": "column"} for c in hit[1]], schema_kind="sql")
            elif tech == "redis":
                key = _lit(sf.node_text(nargs[0])) if nargs else None
                logical = (re.split(r"[:{]", key)[0] + ":*") if key and re.search(r"[:{]", key) and re.split(r"[:{]", key)[0] else None
            elif tech == "mongodb":
                logical = self._mongo_collection(n, root, members)
            if tech == "sql":
                tech = repo.tech
            self._emit_store(n, tech, operation, logical, op)
            return
        # (e) clients held on an application object: current_app.elasticsearch.search(...), app.redis.get(...)
        for seg in parts[1:-1]:
            tech = SEGMENT_TECH.get(seg.lower())
            if tech and (WRITE_RX.match(op) or READ_RX.match(op) or op in ("index", "search", "delete")):
                self._emit_store(n, tech, "write" if (WRITE_RX.match(op) or op in ("index", "delete")) and op != "search" else "read", None, op)
                return
        if op in ("enqueue", "enqueue_call", "enqueue_in", "enqueue_at") and repo.rq:
            self._emit_store(n, "redis", "write", "rq:*", op)
