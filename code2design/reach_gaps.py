"""Where an entry point's reach is incomplete.

The call graph resolves a call to the functions it can run. A call it cannot resolve usually goes to a library
(`res.json`, `logger.info`) and is no gap. But when the call goes into the application's own code (a method of an
injected service, a function imported from another module of the repository, a repository-typed field, a Go value of a
type the repository declares) and nothing resolves it, whatever that code reads, writes or calls is missing from the
model. Such calls on an entry point's path are listed on the entry point as `reach_gaps`, so a reviewer sees which
routes the tool could not follow to the end. A call a detector already modelled (a store access, an outbound call or an
explicit call edge on that line) is no gap.

Each listed place has a kind: `handler_not_found`, `unfollowed_call` (a call into the application's own code that
resolves to nothing, or only to test doubles), `unrecognised_access` (reached code that uses a database client but in
which no access was recognised), `unnamed_table` (an access whose table or collection is unknown), `unclear_call` and
`reaches_nothing` (for an entry point that reaches nothing at all: weaker signs, listed so a reviewer can check them).

This module relies only on the call graph's resolution API, so it can be measured against earlier versions of the tool.
"""
from collections import OrderedDict

MODELLED_KINDS = ("store_access", "outbound_call", "call_edge")
MAX_PER_ENTRY = 10
# stores organised in named tables or collections: an access whose table is unknown is an imprecise edge
TABLED = {"postgres", "mysql", "sqlite", "mssql", "sql", "oracle", "mariadb", "mongodb", "dynamodb", "cassandra", "firestore", "cosmosdb"}


def _call_types(cg):
    import sys
    mod = sys.modules[type(cg).__module__]
    return getattr(mod, "CALL_TYPES")


def _walk(cg):
    import sys
    pkg = type(cg).__module__.rsplit(".", 1)[0]
    return getattr(sys.modules[pkg + ".index"], "walk")


def _modelled(facts):
    out = set()
    for kind in MODELLED_KINDS:
        for f in facts.by_kind(kind):
            fl = f.get("file")
            if kind == "call_edge" and f.get("line"):
                out.add((fl, f["line"]))
            for ev in f.get("evidence") or ():
                for ln in range(ev.get("start_line", 0), (ev.get("end_line") or ev.get("start_line", 0)) + 1):
                    out.add((ev.get("path") or fl, ln))
    return out


GO_BUILTIN = {"error", "string", "int", "int64", "int32", "uint", "byte", "rune", "bool", "float64", "float32", "any", "interface"}


def _go_in_repo(cg, t):
    return bool(t) and isinstance(t, tuple) and len(t) == 2 and t[0] not in (None, "<external>") and t[1] not in GO_BUILTIN


def _go_modules(idx):
    """Module paths declared by the repository's go.mod files."""
    cache = idx.__dict__.setdefault("_rg_go_modules", None)
    if cache is None:
        import os, re
        cache = []
        for dirpath, _dirs, files in os.walk(idx.root):
            if "go.mod" in files:
                try:
                    m = re.search(r"^module\s+(\S+)", open(os.path.join(dirpath, "go.mod"), encoding="utf-8", errors="replace").read(), re.M)
                except OSError:
                    m = None
                if m:
                    cache.append(m.group(1))
            _dirs[:] = [d for d in _dirs if d not in ("vendor", "node_modules", ".git")]
        idx.__dict__["_rg_go_modules"] = cache
    return cache


def _interface_without_impl(cg, sf, type_name):
    """True when type_name is an interface (or abstract class) the repository declares and nothing in it implements."""
    import re
    tf = cg.idx.type_file(sf, type_name)
    if not tf or tf not in cg.idx.files:
        return False
    text = cg.idx.files[tf].text
    if not re.search(r"\b(?:interface|abstract\s+class)\s+" + re.escape(type_name) + r"\b", text):
        return False
    return not cg.classes.impls.get(type_name)


def _classify(cg, sf, cls, parts, line):
    """Why an unresolved call goes into the application's own code, or None when it does not (or cannot be told)."""
    import re
    root, members = parts[0], parts[1:]
    idx, classes = cg.idx, cg.classes
    if sf.lang == "go":
        if not members:
            return None
        if root in getattr(sf, "go_imports", {}):
            d = sf.go_imports.get(root)
            if d is not None:
                declared = re.compile(r"^\s*(?:func|var|const|type)\s+(?:\([^)]*\)\s*)?" + re.escape(members[0]) + r"\b|^\s*(?:var\s+|const\s+)?" + re.escape(members[0]) + r"\s*(?:[\w*.\[\]]+\s*)?=", re.M)
                if any(declared.search(f.text) for p_, f in idx.files.items() if p_.endswith(".go") and __import__("os").path.dirname(p_) == d):
                    return None           # declared there (a package variable's method, or a function the graph missed for another reason)
                return f"{root}.{members[0]}() is in the repository package {d}, but the package does not declare {members[0]}"
            spec = next((sp for sp, _ln, names in sf.imports if root in names or sp.rsplit("/", 1)[-1] == root), None)
            mod = next((m for m in _go_modules(idx) if spec and (spec == m or spec.startswith(m + "/"))), None)
            if mod:
                return f"{root} is the package {spec} of this module ({mod}), but the tool could not find its directory, so {root}.{members[0]}() could not be followed"
            return None
        try:
            spec = cg._go_scope(sf.path, line).get(root)
            cur = cg._go_spec_type(sf.path, spec) if spec is not None else None
        except Exception:
            return None
        if not _go_in_repo(cg, cur):
            return None
        chain = [root]
        for m in members[:-1]:
            try:
                nxt = cg._go_field(cur[0], cur[1], m)
            except Exception:
                return None
            if not _go_in_repo(cg, nxt):
                return None
            chain.append(m); cur = nxt
        meth = members[-1]
        iface = getattr(cg, "_go_ifaces", {}).get(tuple(cur))
        if iface is not None and meth in iface:
            return f"{'.'.join(chain)} is the interface {cur[1]} of the repository, and no implementation of {meth}() was found"
        return None
    if root in ("this", "self"):
        if len(members) < 2 or not cls or sf.lang == "python":
            return None
        field, meth = members[0], members[1]
        try:
            ft = classes.field_type(sf.path, cls, field)
        except Exception:
            ft = None
        if ft and _interface_without_impl(cg, sf, ft[0]):
            return f"{root}.{field} is the interface {ft[0]} of the repository, and no implementation of {meth}() was found"
        return None
    if sf.lang in ("java", "c_sharp", "typescript", "tsx") and members and cls:
        try:
            ft = classes.field_type(sf.path, cls, root)
        except Exception:
            ft = None
        if ft and _interface_without_impl(cg, sf, ft[0]):
            return f"{root} is the interface {ft[0]} of the repository, and no implementation of {members[0]}() was found"
        return None
    if sf.lang == "python" and root in sf.bindings:
        try:
            tfile, sym = idx.resolve_symbol(sf, sf.bindings[root])
        except Exception:
            return None
        if not tfile or tfile not in idx.files:
            return None
        name = sym if sym else (members[0] if members else None)
        if not name:
            return None
        text = idx.files[tfile].text
        if re.search(r"_pb2(?:_grpc)?\.py$", tfile) or re.search(r"@generated|DO NOT EDIT|Generated by the protocol buffer compiler", text[:2000]):
            return None                   # generated code builds its names at run time
        defined = re.search(r"^\s*(?:async\s+def|def|class)\s+" + re.escape(name) + r"\b|^\s*" + re.escape(name) + r"\s*[:=]|\bimport\b[^\n]*\b" + re.escape(name) + r"\b", text, re.M)
        if not defined:
            return f"{'.'.join(parts)}() is imported from {tfile}, which does not define {name}"
    return None


def _repo_method_names(cg):
    names = cg.__dict__.get("_rg_names")
    if names is None:
        names = set()
        for f, q in cg.functions:
            if not q.startswith("<"):
                names.add(q.split("#")[0].rsplit(".", 1)[-1])
        cg.__dict__["_rg_names"] = names
    return names


def _weak(cg, sf, parts, line):
    """An unresolved method call on a value the tool could not type (not a library import, not a type name): it may
    go into the application's own code. Used only for entry points that reach nothing at all."""
    root, members = parts[0], parts[1:]
    if not members or members[-1] not in _repo_method_names(cg):
        return False                      # no function of that name in the repository: a library call
    if root in ("this", "self", "super", "cls", "console", "logger", "log", "fmt", "errors", "strings",
                                "strconv", "json", "time", "math", "os", "Object", "Array", "JSON", "Promise", "Math"):
        return False
    if sf.lang == "go":
        if root in getattr(sf, "go_imports", {}):
            return False
        try:
            spec = cg._go_scope(sf.path, line).get(root)
            t = cg._go_spec_type(sf.path, spec) if spec is not None else None
        except Exception:
            t = None
        if t is not None and not _go_in_repo(cg, t):
            return False                  # a value of a library or builtin type (http.ResponseWriter, error, ...)
        return True
    if root in ("req", "res", "request", "response", "ctx", "c", "w", "r", "next", "reply", "params", "args", "kwargs", "e", "err", "error", "i", "item", "x", "data", "result", "str", "s", "app", "router", "server", "group", "endpoints"):
        return False                      # the request, the response, the framework's app or router: library objects
    if root in sf.bindings:
        return False                      # an import: decided by the strong rules
    if sf.lang in ("java", "c_sharp") and root[:1].isupper():
        return False                      # a static call on a type
    return True


_DOUBLE_RX = None


def _test_double(key):
    """A call-graph key in a mock, fake or stub: generated or hand-written test doubles are not production code."""
    import re
    global _DOUBLE_RX
    if _DOUBLE_RX is None:
        _DOUBLE_RX = (re.compile(r"(?:^|/)(?:mocks?|fakes?|stubs?|testdata|__mocks__)/", re.I),
                      re.compile(r"(?:^|/)(?:mock|fake|stub)(?:s?_\w+|[A-Z]\w*)?\.\w+$"),
                      re.compile(r"(?:^|[./])(?:Mock|Fake|Stub)[A-Z]\w*"))
    f, q = key[0], key[1] if len(key) > 1 else ""
    d, fname, typ = _DOUBLE_RX
    return bool(d.search(f) or fname.search(f) or typ.search(q or "") or typ.search(f))


def scan(idx, cg, facts):
    """({caller key: [(path, line, call text, reason)]} for unresolved calls into the application's own code,
    {caller key: [(path, line, call text)]} for unresolved calls on values the tool could not type)."""
    import re
    call_types, walk = _call_types(cg), _walk(cg)
    modelled = _modelled(facts)
    out, weak = {}, {}
    for sf in idx.files.values():
        if getattr(sf, "is_test", False):
            continue
        for n in walk(sf.tree.root_node):
            if n.type not in call_types:
                continue
            line = sf.line(n)
            if (sf.path, line) in modelled:
                continue
            txt = re.sub(r"\s+", "", cg._callee_text(sf, n))
            txt = re.sub(r"<[^<>()]*>", "", txt)
            head = txt.split("(")[0]
            parts = [p for p in re.split(r"[.?!]+", head) if re.match(r"^\w+$", p)]
            if not parts:
                continue
            cls = cg.classes.class_at(sf.path, line)
            try:
                targets = cg._resolve(sf, cls, parts, line)
            except Exception:
                continue
            if targets:
                if all(_test_double(t) for t in targets):
                    caller = cg.enclosing(sf.path, line)
                    out.setdefault(caller, []).append((sf.path, line, ".".join(parts) + "()",
                        f"{'.'.join(parts)}() resolves only to test doubles ({targets[0][0]}), not to the code that runs in production"))
                continue
            reason = _classify(cg, sf, cls, parts, line)
            if reason:
                caller = cg.enclosing(sf.path, line)
                out.setdefault(caller, []).append((sf.path, line, ".".join(parts) + "()", reason))
            elif _weak(cg, sf, parts, line):
                caller = cg.enclosing(sf.path, line)
                weak.setdefault(caller, []).append((sf.path, line, ".".join(parts) + "()"))
    return out, weak


# database clients and ORMs, by the import that brings them in
DB_IMPORTS = {
    "go": ("database/sql", "github.com/jackc/pgx", "github.com/Masterminds/squirrel", "github.com/doug-martin/goqu", "gorm.io/gorm",
           "github.com/jinzhu/gorm", "github.com/jmoiron/sqlx", "go.mongodb.org/mongo-driver", "github.com/uptrace/bun",
           "github.com/go-pg/pg", "entgo.io/ent", "github.com/redis/go-redis", "github.com/go-redis/redis", "github.com/lib/pq",
           "github.com/mattn/go-sqlite3", "modernc.org/sqlite", "github.com/go-sql-driver/mysql"),
    "python": ("sqlalchemy", "flask_sqlalchemy", "django.db", "psycopg", "psycopg2", "asyncpg", "pymongo", "motor", "peewee",
               "tortoise", "sqlmodel", "aiosql", "pugsql", "databases", "redis", "mongoengine", "pony"),
    "js": ("typeorm", "sequelize", "mongoose", "knex", "@prisma/client", "pg", "mysql", "mysql2", "mongodb", "redis", "ioredis",
           "drizzle-orm", "objection", "better-sqlite3", "sqlite3", "@mikro-orm/core", "kysely"),
    "java": ("javax.persistence", "jakarta.persistence", "org.springframework.data", "org.springframework.jdbc", "org.hibernate",
             "org.apache.ibatis", "org.mybatis", "java.sql", "org.jooq", "com.mongodb"),
    "c_sharp": ("Microsoft.EntityFrameworkCore", "Dapper", "System.Data", "MongoDB.Driver", "Npgsql", "Microsoft.Data.SqlClient",
                "StackExchange.Redis"),
}
DB_CALL_RX = None
CALLER_RULE = True
EMPTY_RULE = True


def _db_import(sf):
    lang = "js" if sf.lang in ("javascript", "typescript", "tsx") else sf.lang
    pkgs = DB_IMPORTS.get(lang, ())
    for spec, _line, _names in getattr(sf, "imports", ()):
        for p in pkgs:
            if spec == p or spec.startswith(p + "/") or spec.startswith(p + ".") or (lang == "python" and spec.split(":")[0].split(".")[0] == p):
                return p
    return None


def silent_data_code(idx, cg, facts, owners=None):
    """{function key: package} for functions in files that use a database client, whose bodies make data-access calls,
    but in which no store access was recognised: the tool reached the code but could not tell what it reads or writes."""
    import re
    global DB_CALL_RX
    if DB_CALL_RX is None:
        DB_CALL_RX = re.compile(r"([\w.]+?)\.(?:Query|QueryRow|QueryContext|QueryRowContext|Exec|ExecContext|Select|Insert|Update|Delete|Find\w*|"
                                r"Save|Create|Scan|Where|From|Collection|Aggregate|NewSelect|NewInsert|NewUpdate|NewDelete|"
                                r"execute|executemany|fetch\w*|query|filter|filter_by|get_or_create|bulk_create|commit|"
                                r"find\w*|save|create|update\w*|delete\w*|insert\w*|select|aggregate|upsert|"
                                r"createQuery|persist|merge|remove|ExecuteAsync|QueryAsync|SaveChanges\w*|ToListAsync|FirstOrDefault\w*)\s*\(")
    owned = set()
    if owners is not None:                # the functions synthesis attributed a data access to
        ids = {f["id"] for f in facts.by_kind("store_access")}
        owned = {v for k, v in owners.items() if k in ids}
    spans = {}
    for f in facts.by_kind("store_access"):
        for ev in f.get("evidence") or ():
            spans.setdefault(ev.get("path") or f.get("file"), []).append(ev.get("start_line", 0))
    callers = {}
    for c, ts in cg.calls.items():
        for t in ts:
            callers.setdefault(t, set()).add(c)
    out = {}
    for key, (start, end) in cg.functions.items():
        f, q = key
        if q.startswith("<module") or f not in idx.files:
            continue
        sf = idx.files[f]
        if getattr(sf, "is_test", False):
            continue
        pkg = _db_import(sf)
        if not pkg:
            continue
        if key in owned or any(start <= ln <= end for ln in spans.get(f, ())):
            continue
        body = "\n".join(sf.lines[start - 1:end])
        if any(_db_handle(m.group(1)) for m in DB_CALL_RX.finditer(body)) and not (CALLER_RULE and callers.get(key, set()) & owned):
            out[key] = pkg                # (a helper running SQL its callers built is covered by their accesses)
    return out


DB_HANDLES = {"db", "_db", "tx", "conn", "connection", "session", "pool", "qb", "builder", "querybuilder", "sql", "stmt",
              "collection", "coll", "em", "entitymanager", "jdbctemplate", "jdbc", "_context", "context", "dbcontext",
              "database", "cursor", "cur", "objects", "mongo", "rdb", "redis", "orm", "knex", "prisma", "sequelize", "repository"}


REQUEST_ROOTS = {"c", "ctx", "req", "request", "r", "w", "res", "response", "args", "form", "params", "query", "body",
                 "headers", "cookies", "session_state", "e", "event", "env", "os", "config", "settings", "json", "fmt",
                 "strings", "time", "math", "array", "list", "dict", "map", "set", "str", "string", "path", "url", "router", "app"}


def _db_handle(chain):
    """Could a data-access-looking call on this receiver chain be a database call? Not when it is made on the request,
    the response, the framework context or a plain value (`c.Query("tag")`, `request.args.get`, `strings.Select`)."""
    segs = [x for x in chain.split(".") if x]
    if not segs:
        return False
    if any(seg.lower() in DB_HANDLES or seg.lower().endswith(("repository", "dbcontext")) for seg in segs):
        return True
    if segs[0].lower() in REQUEST_ROOTS:
        return False
    return segs[0] not in ("self", "this") or len(segs) > 1     # self.follows.filter(), not self.save()


def annotate(synth, ir):
    """Set `reach_gaps` on each entry point of `ir` whose handler is unknown or whose reach meets unresolved calls."""
    found, weak = scan(synth.idx, synth.cg, synth.facts)
    silent = silent_data_code(synth.idx, synth.cg, synth.facts, getattr(synth, "owner_of", None))
    by_id = {e["id"]: e for e in ir["entry_points"]}
    stores = {s["id"]: s for s in ir.get("stores", [])}
    for eid, ep in sorted(by_id.items()):
        if ep.get("provided_by"):
            continue                       # library code the application enabled: not traced by design
        key = synth.handler_key.get(eid)
        gaps = []
        if key is None and not ep.get("reaches") and not ep.get("infrastructure"):
            ev = ep["evidence"][0]
            gaps.append(OrderedDict(kind="handler_not_found", path=ev["path"], line=ev["start_line"], call="", reason="the handler of this entry point was not found, so nothing it reaches is shown"))
        keys = set(synth.reach_set.get(eid, ())) | ({key} if key is not None else set())
        seen = set()
        for k in sorted(keys, key=lambda k: tuple(str(x) for x in k)):
            for path, line, call, reason in found.get(k, ()):
                if (path, line) not in seen:
                    seen.add((path, line))
                    gaps.append(OrderedDict(kind="unfollowed_call", path=path, line=line, call=call, reason=reason))
        for k in sorted(keys, key=lambda k: tuple(str(x) for x in k)):
            if k in silent:
                start = synth.cg.functions[k][0]
                if (k[0], start) not in seen:
                    seen.add((k[0], start))
                    gaps.append(OrderedDict(kind="unrecognised_access", path=k[0], line=start, call=k[1].split("#")[0] + "()",
                                            reason=f"{k[1].split('#')[0]}() uses {silent[k]}, but no table or collection access in it was recognised"))
        for t in ep.get("reaches", ()):
            st = stores.get(t)
            if st is not None and not st.get("logical_name") and st.get("technology") in TABLED:
                ev = st["evidence"][0]
                gaps.append(OrderedDict(kind="unnamed_table", path=ev["path"], line=ev["start_line"], call="",
                                        reason=f"reaches {st['name']}, whose table or collection the tool could not name"))
        if not gaps and not ep.get("reaches") and not ep.get("infrastructure") and ep.get("protocol") != "in_process":
            calls = []
            for k in sorted(keys, key=lambda k: tuple(str(x) for x in k)):
                for path, line, call in weak.get(k, ()):
                    if (path, line) not in seen:
                        seen.add((path, line))
                        calls.append((path, line, call))
            for path, line, call in calls[:3]:
                gaps.append(OrderedDict(kind="unclear_call", path=path, line=line, call=call,
                                        reason=f"this entry point reaches no store or service, and the tool could not tell whether {call} runs the repository's own {call.rsplit('.', 1)[-1][:-2]}()"))
            if not gaps and EMPTY_RULE and ir.get("stores") and ep.get("method") not in ("OPTIONS", "HEAD"):
                ev = ep["evidence"][0]
                gaps.append(OrderedDict(kind="reaches_nothing", path=ev["path"], line=ev["start_line"], call="",
                                        reason="this entry point reaches no store, service or external system, though the application has data stores: "
                                               "if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation)"))
        if gaps:
            gaps.sort(key=lambda g: (g["path"], g["line"]))
            if len(gaps) > MAX_PER_ENTRY:
                more = len(gaps) - MAX_PER_ENTRY
                gaps = gaps[:MAX_PER_ENTRY] + [OrderedDict(kind="more", path=gaps[MAX_PER_ENTRY]["path"], line=gaps[MAX_PER_ENTRY]["line"], call="", reason=f"{more} more calls the tool could not follow")]
            ep["reach_gaps"] = gaps
    return ir
