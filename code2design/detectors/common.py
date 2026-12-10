"""Helpers shared by the language detectors."""
import re
from ..model import evidence, LOCAL_HOSTS, PLACEHOLDER_RX

SQL_TABLE_RX = re.compile(r"\b(?:FROM|INTO|UPDATE|JOIN|TABLE)\s+(?:IF\s+(?:NOT\s+)?EXISTS\s+)?[`\"'\[]?([A-Za-z_][A-Za-z0-9_.]*)", re.I)
SQL_COLUMNS_RX = [re.compile(r"INSERT\s+INTO\s+[`\"']?([A-Za-z_][\w.]*)[`\"']?\s*\(([^)]*)\)", re.I),
                  re.compile(r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?[`\"']?([A-Za-z_][\w.]*)[`\"']?\s*\(([^;]*)\)", re.I | re.S)]
SQL_KEYWORDS = {"select", "set", "where", "values", "dual", "information_schema", "the", "a", "exists", "null"}
URL_RX = re.compile(r"\b(https?)://([A-Za-z0-9.-]+\.[A-Za-z]{2,}|localhost|\d+\.\d+\.\d+\.\d+|[a-z][a-z0-9-]*)(?::\d+)?")


def sql_operation(sql):
    if re.search(r"\b(INSERT|UPDATE|DELETE|CREATE|DROP|ALTER|TRUNCATE|REPLACE)\b", sql, re.I):
        return "write"
    if re.search(r"\bSELECT\b", sql, re.I):
        return "read"
    return "unknown"


def _not_a_table(sql, kw, start, name_end):
    """True when `FROM x` / `JOIN x` at this match names no table: a FROM inside a function's parentheses
    (EXTRACT(MONTH FROM d), TRIM(BOTH ' ' FROM s), SUBSTRING(s FROM 2)), IS [NOT] DISTINCT FROM, or a
    set-returning function call (FROM unnest(:ids), FROM generate_series(..))."""
    kw = kw.upper()
    if kw not in ("FROM", "JOIN"):
        return False
    if re.match(r"\s*\(", sql[name_end:]):
        return True
    if kw == "FROM":
        before = sql[:start]
        if re.search(r"\bIS\s+(?:NOT\s+)?DISTINCT\s+$", before, re.I):
            return True
        depth, open_at = 0, None
        for i in range(len(before) - 1, -1, -1):
            c = before[i]
            if c == ")":
                depth += 1
            elif c == "(":
                if depth == 0:
                    open_at = i
                    break
                depth -= 1
        if open_at is not None and re.search(r"\w\s*$", before[:open_at]) and not re.search(r"\b(?:SELECT|DELETE)\b", before[open_at:], re.I) \
                and not re.search(r"\b(?:AS|IN|EXISTS|ANY|ALL|SOME|LATERAL)\s*$", before[:open_at], re.I):
            return True
    return False


def sql_table(sql):
    sql = sql or ""
    for m in SQL_TABLE_RX.finditer(sql):
        if _not_a_table(sql, m.group(0).split()[0], m.start(), m.end()):
            continue
        if m.group(1).lower() not in SQL_KEYWORDS:
            return m.group(1).split(".")[-1]
        return None
    return None


def sql_tables(sql):
    """[(table, operation)] for one statement: its own table with the statement's operation, then every other
    table it selects from or joins (read). Names of its own WITH clauses are not tables."""
    sql = sql or ""
    ctes = {m.lower() for m in re.findall(r"(?:\bWITH|,)\s+(\w+)\s+AS\s*\(", sql, re.I)}
    out = {}
    main = sql_table(sql)
    if main and main.lower() in ctes:
        main = None
    if main:
        out[main] = sql_operation(sql)
    im = re.match(r"\s*(?:INSERT|REPLACE)\s+(?:IGNORE\s+)?(?!INTO\b)[`\"]?([A-Za-z_]\w*)[`\"]?\s+(?:SET\b|\()", sql, re.I)   # MySQL: INSERT t SET a=?
    if im:
        main = main or im.group(1)
        out[im.group(1)] = "write"
    for m in re.finditer(r"\b(FROM|JOIN|INTO|UPDATE)\s+[`\"\[]?([A-Za-z_][\w.]*)", sql, re.I):
        t = m.group(2).split(".")[-1]
        if t.lower() in SQL_KEYWORDS or t.lower() in ctes or _not_a_table(sql, m.group(1), m.start(), m.end()):
            continue
        if m.group(1).upper() in ("INTO", "UPDATE") or (m.group(1).upper() == "FROM" and re.search(r"\bDELETE\s+$", sql[:m.start()], re.I)):
            out[t] = "write"
        else:
            out.setdefault(t, "read")
    return sorted(out.items(), key=lambda kv: (kv[0] != main, kv[0]))


def named_sql_files(root, skip=("node_modules", ".git", "vendor", "migrations", "test", "tests")):
    """{query name: (relative path, line, sql)}: the first statement of each name (see named_sql_queries)."""
    return {k: v[0] for k, v in named_sql_queries(root, skip).items()}


def named_sql_queries(root, skip=("node_modules", ".git", "vendor", "migrations", "test", "tests")):
    """{query name: [(relative path, line, sql), ..]} from .sql files that name each statement with a
    `-- name: x` (aiosql, yesql, sqlc) or `-- :name x :one` (PugSQL) comment. Every file that defines a name
    is kept: separate loaders often reuse a name. Dashes become underscores and the operator suffix
    (`!`, `<!`, `*!`, `^`, `$`) is dropped."""
    import os
    out = {}
    for d, dirs, files in os.walk(root):
        dirs[:] = sorted(x for x in dirs if x not in skip and not x.startswith("."))
        for f in sorted(files):
            if not f.endswith(".sql"):
                continue
            try:
                text = open(os.path.join(d, f), encoding="utf-8", errors="replace").read()
            except OSError:
                continue
            marks = list(re.finditer(r"^--\s*(?:name:\s*|:name(?::\s*|\s+))([\w-]+)[^\n]*$", text, re.M))
            for i, m in enumerate(marks):
                body = text[m.end():marks[i + 1].start() if i + 1 < len(marks) else len(text)]
                body = re.sub(r"--[^\n]*", "", body)
                out.setdefault(m.group(1).replace("-", "_"), []).append((os.path.relpath(os.path.join(d, f), root).replace(os.sep, "/"), text[:m.start()].count("\n") + 1, body))
    return out


def sql_schema(sql):
    """(table, [columns]) from an INSERT/CREATE TABLE literal, or None."""
    for rx in SQL_COLUMNS_RX:
        m = rx.search(sql or "")
        if m:
            cols = [c.strip().strip('`"[]').split()[0] for c in m.group(2).split(",")
                    if c.strip() and not c.strip().upper().startswith(("PRIMARY", "FOREIGN", "UNIQUE", "CONSTRAINT", "KEY", "INDEX", "CHECK"))]
            cols = [c for c in cols if re.match(r"^[A-Za-z_]\w*$", c)]
            if cols:
                return m.group(1).split(".")[-1], cols
    return None


def host_of_url(url):
    """(host, scheme) for a literal URL, else (None, None)."""
    m = re.match(r"^(https?)://([^/:${}`'\"\s<>]+)", url or "")
    if m and re.match(r"^[A-Za-z0-9.-]+$", m.group(2)):
        return m.group(2).lower(), m.group(1)
    return None, None


def is_local(host):
    return bool(host) and (host in LOCAL_HOSTS or host.startswith(("127.", "localhost")))


def looks_like_secret_literal(value):
    v = (value or "").strip("'\"` ")
    return len(v) >= 6 and not PLACEHOLDER_RX.search(v) and not v.startswith(("process.env", "os.environ", "$")) and " " not in v.strip()


def grpc_service_name(raw):
    """CartServiceImpl / hipstershop.CartService / add_CartServiceServicer_to_server -> CartService."""
    raw = re.sub(r"^add_|_to_server$", "", raw.split(".")[-1])
    raw = re.sub(r"(Servicer|Impl|Server|Handler)$", "", raw)
    if raw and raw.lower() != "health" and not raw.endswith("Service"):
        raw += "Service"
    return raw or "Service"


def ev(sf, start, end=None, det="", symbol=None):
    return evidence(sf, start, end, det, symbol)


# Database driver packages named in dependency manifests -> SQL engine. Used only when code and
# configuration name no engine, so an ORM model still lands on the right technology.
DRIVER_ENGINES = [
    (r"\b(psycopg2?|psycopg-binary|asyncpg|pg8000|org\.postgresql|Npgsql[\w.]*|github\.com/(?:lib/pq|jackc/pgx))\b|\"pg\"", "postgres"),
    (r"\b(pymysql|mysqlclient|mysql-connector[\w-]*|aiomysql|mysql-connector-j|mysql2|Pomelo\.EntityFrameworkCore\.MySql|MySql\.EntityFrameworkCore|go-sql-driver/mysql)\b", "mysql"),
    (r"\b(Microsoft\.EntityFrameworkCore\.SqlServer|pyodbc|pymssql|mssql-jdbc|tedious|denisenkom/go-mssqldb)\b", "mssql"),
    (r"\b(Microsoft\.EntityFrameworkCore\.Sqlite|sqlite3|better-sqlite3|mattn/go-sqlite3)\b", "sqlite"),
]
MANIFESTS = ("requirements", "pyproject.toml", "Pipfile", "package.json", "pom.xml", "build.gradle", "go.mod")


def manifest_engine(idx):
    """The single SQL engine whose driver the dependency manifests declare, else None."""
    import os
    import re as _re
    hits = set()
    for rel in idx.config_files:
        fn = os.path.basename(rel)
        if not (fn.startswith(MANIFESTS) or fn.endswith(".csproj")):
            continue
        try:
            with open(os.path.join(idx.root, rel), encoding="utf-8", errors="replace") as fh:
                text = fh.read(200000)
        except OSError:
            continue
        for rx, tech in DRIVER_ENGINES:
            if _re.search(rx, text):
                hits.add(tech)
    if len(hits) > 1:
        hits.discard("sqlite")
    return sorted(hits)[0] if len(hits) == 1 else None


def snake_case(name):
    """OrderItem -> order_item, HTTPRequestLog -> http_request_log."""
    s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", name or "")
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s)
    return s.lower()


def effective_table(orm, cls, explicit=None):
    """The table an ORM entity class maps to when no explicit name overrides it: the store's logical name.
    typeorm, flask_sqlalchemy and spring_jpa snake_case the class name; gorm also pluralises the last word;
    sqlmodel lower-cases it; any other ORM keeps the class name."""
    if explicit:
        return explicit
    if orm in ("typeorm", "flask_sqlalchemy", "spring_jpa"):
        return snake_case(cls)
    if orm == "gorm":
        s = snake_case(cls)
        if re.search(r"[^aeiou]y$", s):
            return s[:-1] + "ies"
        return s + ("es" if re.search(r"(s|x|z|ch|sh)$", s) else "s")
    if orm == "sqlmodel":
        return (cls or "").lower()
    return cls


def prisma_tables(idx):
    """schema.prisma: lower-cased model name -> table name (`@@map("users")`, else the model name)."""
    import os
    if getattr(idx, "_prisma_tables", None) is None:
        out = {}
        for rel in sorted(idx.config_files):
            if not rel.endswith(".prisma"):
                continue
            try:
                text = open(os.path.join(idx.root, rel), encoding="utf-8", errors="replace").read()
            except OSError:
                continue
            for m in re.finditer(r"^model\s+(\w+)\s*\{([^}]*)\}", text, re.M):
                mm = re.search(r"@@map\(\s*(?:name\s*:\s*)?\"([^\"]+)\"", m.group(2))
                out[m.group(1).lower()] = mm.group(1) if mm else m.group(1)
        idx._prisma_tables = out
    return idx._prisma_tables
