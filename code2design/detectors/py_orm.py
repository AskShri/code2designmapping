"""SQLAlchemy object navigation for the Python detector: what a statement reads or writes through the ORM
beyond the `Model.query...` / `session.<op>(Model)` calls the main detector resolves.

Documented behaviour this module follows:
- SQLAlchemy Core tables, `name = Table("table", metadata, ...)` / `db.Table(...)`, are tables of their own; a
  many-to-many `relationship(..., secondary=table)` reads that table and the target table when it is loaded,
  and `append()/remove()` on such a collection inserts/deletes rows of the association table at flush.
- A `relationship()` attribute is lazily loaded on first access (SELECT of the target table); `backref="x"` /
  `backref=backref("x")` puts the reverse attribute `x` on the target class; lazy="dynamic" makes it a query.
- `join(Model.rel)` and `Model.rel.any()/has()` join / EXISTS over the related (and association) tables.
- A query object can be held in a variable and run later (`q = Model.query; q = q.filter(..); q.all()`).
- Flask-SQLAlchemy: `SQLAlchemy(model_class=X)` makes X the base of `db.Model`, so models inherit its methods.
- Flask-JWT-Extended: the callback registered with `user_loader_callback_loader` (3.x) / `user_lookup_loader`
  (4.x) runs in every `jwt_required` / `jwt_optional` view and is what `current_user` returns; Flask-Login's
  `user_loader` / `request_loader` callback is what `login_required` and `current_user` load.
- marshmallow: `dump()` (and flask-apispec `@marshal_with(schema)`, flask-smorest `@blp.response(.., schema)`)
  reads every dumped field with getattr on the object, so a relationship field loads it and a property runs.
"""
import re

from ..index import walk

_TABLE_RX = re.compile(r"^([A-Za-z_]\w*)\s*=\s*(?:([\w.]+)\.)?Table\(\s*[rbu]?['\"]([\w.]+)['\"]", re.M)
# `Table` imported from SQLAlchemy (bare name), the sqlalchemy module (aliased or not) and Flask-SQLAlchemy instances
_SA_TABLE_IMPORT_RX = re.compile(r"^\s*from\s+sqlalchemy(?:\.[\w.]+)?\s+import\s+(?:\([^)]*\bTable\b(?!\s+as\b)|[^\n(]*\bTable\b(?!\s+as\b))", re.M)
_SA_MODULE_RX = re.compile(r"^\s*import\s+sqlalchemy(?:\s+as\s+(\w+))?\s*$", re.M)
_FSA_INSTANCE_RX = re.compile(r"^\s*(\w+)\s*(?::[^=\n]+)?=\s*(?:flask_sqlalchemy\.)?SQLAlchemy\(", re.M)
_REL_RX = re.compile(r"^[ \t]+(\w+)\s*(?::\s*([^=\n]+))?=\s*(?:[\w.]+\.)?(?:relationship|Relationship|relation)\(", re.M)
# query builder methods that keep the query (or its single row) of the same model
QUERY_KEEP = {"filter", "filter_by", "order_by", "join", "outerjoin", "first", "all", "one", "one_or_none", "get", "limit", "offset",
              "first_or_404", "get_or_404", "one_or_404", "paginate", "options", "distinct", "group_by", "having", "with_for_update",
              "select_from", "where", "params", "enable_eagerloads", "union", "union_all", "slice"}
QUERY_TERMINAL = {"all", "first", "one", "one_or_none", "get", "count", "paginate", "scalar", "first_or_404", "get_or_404", "one_or_404",
                  "exists", "delete", "update", "__iter__"}
QUERY_ARGS = {"join", "outerjoin", "filter", "where", "select_from", "options", "join_from"}
COLLECTION_WRITE = {"append", "remove", "extend", "clear", "add", "discard", "pop", "insert"}
JWT_LOADERS = {"user_loader_callback_loader": "jwt", "user_lookup_loader": "jwt"}
LOGIN_LOADERS = {"user_loader": "login", "request_loader": "login"}
GUARDS = {"jwt": {"jwt_required", "jwt_optional", "fresh_jwt_required", "jwt_refresh_token_required", "verify_jwt_in_request",
                  "verify_jwt_in_request_optional", "verify_fresh_jwt_in_request"},
          "login": {"login_required", "fresh_login_required"}}
EXT_PKG = {"jwt": "flask_jwt_extended", "login": "flask_login"}


def _balanced(text, start, limit=4000):
    """Text of the parenthesised group opening at text[start] == '(' (without the parentheses)."""
    depth = 0
    for i in range(start, min(len(text), start + limit)):
        ch = text[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                return text[start + 1:i]
    return text[start + 1:start + limit]


def _split_args(text):
    out, depth, cur, q = [], 0, "", None
    for ch in text:
        if q:
            cur += ch
            if ch == q:
                q = None
            continue
        if ch in "'\"":
            q = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            out.append(cur.strip()); cur = ""
            continue
        cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def _kw(args, name):
    for a in args:
        m = re.match(r"^" + name + r"\s*=\s*(.+)$", a, re.S)
        if m:
            return m.group(1).strip()
    return None


class Rel:
    __slots__ = ("target", "secondary", "dynamic")

    def __init__(self, target, secondary, dynamic):
        self.target, self.secondary, self.dynamic = target, secondary, dynamic


class OrmInfo:
    """Repository-wide SQLAlchemy facts: Core tables, relationship attributes (both sides), the model_class base
    of Flask-SQLAlchemy and the user loaders of the auth extensions."""

    def __init__(self, repo):
        self.repo, idx = repo, repo.idx
        self.tables = {}          # (file, var) -> table name
        self.table_lines = {}     # table name -> (file, line)
        fsa = {m.group(1) for sf in repo.files if "SQLAlchemy(" in sf.text for m in _FSA_INSTANCE_RX.finditer(sf.text)}
        for sf in repo.files:
            if "Table(" not in sf.text:
                continue
            for m in _TABLE_RX.finditer(sf.text):
                if not self._sa_table(sf.text, m.group(2), fsa):
                    continue          # another library's Table (boto3 DynamoDB, rich, ...): not a SQL table
                tname = m.group(3).split(".")[-1]
                self.tables[(sf.path, m.group(1))] = tname
                self.table_lines.setdefault(tname, (sf.path, sf.line_of_offset(m.start())))
        # relationship attributes, declared and backref'd
        self.rels = {}            # model class name -> {attr: Rel}
        for (f, cls), (_t, _f, start, end, kind, _fw) in sorted(repo.model_defs.items()):
            if kind != "sql":
                continue
            sf = idx.files[f]
            body = "\n".join(sf.lines[start - 1:end])
            for m in _REL_RX.finditer(body):
                args = _split_args(_balanced(body, m.end() - 1))
                target = None
                pos = [a for a in args if not re.match(r"^\w+\s*=", a)]
                if pos:
                    tm = re.match(r"^(?:lambda\s*:\s*)?[rbu]?['\"]?([\w.]+)['\"]?$", pos[0])
                    target = tm.group(1).split(".")[-1] if tm else None
                if (target is None or target not in repo.models) and m.group(2):
                    names = [x for x in re.findall(r"\b([A-Z]\w*)\b", m.group(2)) if x in repo.models]
                    target = names[0] if names else target
                if target not in repo.models:
                    continue
                sec = self.table_ref(f, _kw(args, "secondary"))
                lazy = _kw(args, "lazy") or ""
                dyn = "dynamic" in lazy or "write_only" in lazy or bool(m.group(2) and re.search(r"\b(DynamicMapped|WriteOnlyMapped)\b", m.group(2)))
                self.rels.setdefault(cls, {})[m.group(1)] = Rel(target, sec, dyn)
                br = _kw(args, "backref")
                if br:
                    bm = re.match(r"^(?:[\w.]+\.)?backref\(\s*[rbu]?['\"](\w+)['\"](.*)\)$", br, re.S) or re.match(r"^[rbu]?['\"](\w+)['\"]()$", br)
                    if bm:
                        bdyn = bool(re.search(r"lazy\s*=\s*['\"](dynamic|write_only)", bm.group(2)))
                        self.rels.setdefault(target, {}).setdefault(bm.group(1), Rel(cls, sec, bdyn))
        # Flask-SQLAlchemy model_class: the base class of db.Model
        mc = set()
        for sf in repo.files:
            if "model_class" not in sf.text:
                continue
            for m in re.finditer(r"\bSQLAlchemy\(([^()]|\([^()]*\))*?\bmodel_class\s*=\s*(\w+)", sf.text):
                k = repo.resolve_base(sf.path, m.group(2))
                if k:
                    mc.add(k)
        self.model_class = mc.pop() if len(mc) == 1 else None
        # auth extension user loaders: ext -> [(file, function name)]
        self.loaders = {}
        for sf in repo.files:
            if not re.search(r"\.(user_loader_callback_loader|user_lookup_loader|user_loader|request_loader)\b", sf.text):
                continue
            regs = [(m.group(1), m.group(2), m.group(3)) for m in re.finditer(
                r"\b(\w+)\.(user_loader_callback_loader|user_lookup_loader|user_loader|request_loader)\(\s*([\w.]+)\s*\)", sf.text)]
            regs += [(m.group(1), m.group(2), m.group(3)) for m in re.finditer(
                r"^[ \t]*@(\w+)\.(user_loader_callback_loader|user_lookup_loader|user_loader|request_loader)\s*\n(?:[ \t]*@[^\n]*\n)*[ \t]*(?:async[ \t]+)?def[ \t]+(\w+)", sf.text, re.M)]
            for var, meth, fn in regs:
                ctor = re.search(r"\b" + re.escape(var) + r"\s*=\s*(?:[\w.]+\.)?(JWTManager|LoginManager)\(", sf.text)
                ext = {"JWTManager": "jwt", "LoginManager": "login"}.get(ctor.group(1)) if ctor else None
                if ext is None:
                    ext = JWT_LOADERS.get(meth) or (LOGIN_LOADERS.get(meth) if any(s.startswith("flask_login") for s in sf.bindings.values()) else None)
                if ext is None or (ext == "jwt") != (meth in JWT_LOADERS):
                    continue
                target = self._function(sf, fn)
                if target:
                    self.loaders.setdefault(ext, [])
                    if target not in self.loaders[ext]:
                        self.loaders[ext].append(target)
        self._loader_models = {}

    @staticmethod
    def _sa_table(text, recv, fsa):
        """`Table(...)` / `<recv>.Table(...)` is SQLAlchemy's: Table imported from sqlalchemy, the sqlalchemy
        module (`sa.Table`), or a Flask-SQLAlchemy instance (`db.Table`) defined in or imported into the file."""
        if recv is None:
            return bool(_SA_TABLE_IMPORT_RX.search(text))
        if recv == "sqlalchemy" and _SA_MODULE_RX.search(text):
            return True
        if any(m.group(1) == recv for m in _SA_MODULE_RX.finditer(text)):
            return True
        if recv in fsa:
            r = re.escape(recv)
            return bool(re.search(r"^\s*" + r + r"\s*(?::[^=\n]+)?=\s*(?:flask_sqlalchemy\.)?SQLAlchemy\(", text, re.M) or
                        re.search(r"^\s*from\s+\S+\s+import\s+(?:\([^)]*\b" + r + r"\b|[^\n(]*\b" + r + r"\b)", text, re.M) or
                        re.search(r"^\s*" + r + r"\s*=\s*[\w.]*\b" + r + r"\b\s*$", text, re.M))
        return False

    def _function(self, sf, name):
        idx = self.repo.idx
        if re.search(r"^(?:async[ \t]+)?def[ \t]+" + re.escape(name) + r"\b", sf.text, re.M):
            return (sf.path, name)
        head = name.split(".")[0]
        if head in sf.bindings:
            tf, sym = idx.resolve_symbol(sf, sf.bindings[head])
            sym = name.split(".")[-1] if "." in name else (sym or name)
            if tf in idx.files and re.search(r"^(?:async[ \t]+)?def[ \t]+" + re.escape(sym) + r"\b", idx.files[tf].text, re.M):
                return (tf, sym)
        return None

    def table_ref(self, f, expr):
        """Table name of a `secondary=` value: a Core table variable (this module's, an imported one, else the only
        one of that name) or a literal table name."""
        if not expr:
            return None
        lm = re.match(r"^[rbu]?['\"]([\w.]+)['\"]$", expr)
        if lm:
            return lm.group(1).split(".")[-1]
        if not re.match(r"^\w+$", expr):
            return None
        return self.table_var(f, expr)

    def table_var(self, f, var):
        if (f, var) in self.tables:
            return self.tables[(f, var)]
        sf = self.repo.idx.files.get(f)
        if sf is not None and var in sf.bindings:
            tf, sym = self.repo.idx.resolve_symbol(sf, sf.bindings[var])
            if (tf, sym or var) in self.tables:
                return self.tables[(tf, sym or var)]
            return None
        if sf is not None and re.search(r"^" + re.escape(var) + r"\s*=", sf.text, re.M):
            return None                   # a variable of this module that is not a Table
        hits = {t for (ff, v), t in self.tables.items() if v == var}
        return hits.pop() if len(hits) == 1 else None

    def relations(self, model, seen=()):
        """Relationship attributes of a model class, its repository base classes' included."""
        out = {}
        repo = self.repo
        if model in repo.models and model not in seen:
            key = (repo.models[model][1], model)
            for b in repo.class_bases.get(key, []):
                out.update(self.relations(b[1], seen + (model,)))
        out.update(self.rels.get(model, {}))
        return out

    def loader_models(self, ext):
        """Model classes the registered user loader callbacks of an extension return."""
        if ext in self._loader_models:
            return self._loader_models[ext]
        out = []
        idx, repo = self.repo.idx, self.repo
        for f, fn in self.loaders.get(ext, ()):
            sf = idx.files[f]
            m = re.search(r"^([ \t]*)(?:async[ \t]+)?def[ \t]+" + re.escape(fn) + r"\b[^\n]*\n((?:\1[ \t]+[^\n]*\n|[ \t]*\n)*)", sf.text + "\n", re.M)
            if not m:
                continue
            ann = re.search(r"\)\s*->\s*([^:\n]+):", sf.text[m.start():m.start() + 400])
            texts = re.findall(r"\breturn\b([^\n]*)", m.group(2)) + ([ann.group(1)] if ann else [])
            view = repo.models_view(f)
            for t in texts:
                for x in re.findall(r"\b([A-Z]\w*)\b", t):
                    if x in view and repo.models[x][4] == "sql" and x not in out:
                        out.append(x)
        self._loader_models[ext] = out
        return out

    def defining_class(self, model, method, seen=None):
        """(file, class, def line text) of the class in a model's repository MRO (the Flask-SQLAlchemy model_class
        included) that defines `method`, else None."""
        repo, C, idx = self.repo, repo_classes(self.repo), self.repo.idx
        if model not in repo.models:
            return None
        todo, seen = [(repo.models[model][1], model)], set()
        while todo:
            key = todo.pop(0)
            if key in seen or key not in C or key[0] not in idx.files:
                continue
            seen.add(key)
            info = C[key]
            lines = idx.files[key[0]].lines[info["start"] - 1:info["end"]]
            for i, ln in enumerate(lines):
                if re.match(r"^[ \t]+(?:async\s+)?def\s+" + re.escape(method) + r"\s*\(", ln):
                    decos = []
                    j = i - 1
                    while j >= 0 and lines[j].strip().startswith("@"):
                        decos.append(lines[j].strip()); j -= 1
                    return key, decos, info["start"] + i
            nxt = [k for k in (repo.resolve_base(key[0], b) for b, _g in info["bases"]) if k]
            if self.model_class and any(b == "Model" and repo.resolve_base(key[0], b) not in C for b, _g in info["bases"]):
                nxt.append(self.model_class)       # db.Model (or an alias of it) is built on the model_class
            todo += nxt
        return None

    def model_bases(self):
        """(file, class) keys of the repository classes that SQL models inherit from (mixins, abstract bases, the
        Flask-SQLAlchemy model_class), not the models themselves."""
        if getattr(self, "_model_bases", None) is None:
            repo, C = self.repo, repo_classes(self.repo)
            out = set()
            for model, mv in repo.models.items():
                if mv[4] != "sql":
                    continue
                todo, seen = [(mv[1], model)], set()
                while todo:
                    key = todo.pop(0)
                    if key in seen or key not in C:
                        continue
                    seen.add(key)
                    if key != (mv[1], model):
                        out.add(key)
                    info = C[key]
                    todo += [k for k in (repo.resolve_base(key[0], b) for b, _g in info["bases"]) if k]
                    if self.model_class and any(b == "Model" and repo.resolve_base(key[0], b) not in C for b, _g in info["bases"]):
                        todo.append(self.model_class)
            if self.model_class:
                out.add(self.model_class)
            self._model_bases = out
        return self._model_bases

    def method_body(self, key, line):
        sf = self.repo.idx.files[key[0]]
        lines = sf.lines
        ind = len(lines[line - 1]) - len(lines[line - 1].lstrip())
        out = []
        for ln in lines[line:]:
            if ln.strip() and len(ln) - len(ln.lstrip()) <= ind:
                break
            out.append(ln)
        return "\n".join(out)


def repo_classes(repo):
    return repo.idx.classes.classes


def orm_info(repo):
    if getattr(repo, "_orm", None) is None:
        repo._orm = OrmInfo(repo)
    return repo._orm


def model_class_defines(repo, model, method):
    """True when the Flask-SQLAlchemy model_class (the base of db.Model) gives a model `method`."""
    info = orm_info(repo)
    hit = info.defining_class(model, method) if info.model_class else None
    return bool(hit)


class OrmWalker:
    """Per-file pass: types expressions as model instances or queries and records what navigating them reads."""

    def __init__(self, pf):
        self.pf, self.sf, self.repo = pf, pf.sf, pf.repo
        self.info = orm_info(pf.repo)
        self.models = pf.models
        self._fn_assign = {}
        self._cache = {}
        self.emitted = set()
        self.proxy = {}            # local name -> extension, for current_user proxies
        for nm, spec in self.sf.bindings.items():
            mod, _, sym = spec.partition(":")
            for ext, pkg in EXT_PKG.items():
                if mod.split(".")[0] == pkg and sym == "current_user":
                    self.proxy[nm] = ext
        self.getters = {nm: ext for nm, spec in self.sf.bindings.items() for ext, pkg in EXT_PKG.items()
                        if spec.split(":")[0].split(".")[0] == pkg and spec.endswith(":get_current_user")}
        self.guards = {nm: ext for nm, spec in self.sf.bindings.items() for ext, pkg in EXT_PKG.items()
                       if spec.split(":")[0].split(".")[0] == pkg and spec.split(":")[-1] in GUARDS[ext]}

    # ------------------------------------------------------------------ emission
    def emit(self, node, operation, table, method):
        key = (self.sf.line(node), operation, table)
        if key in self.emitted or not table:
            return
        self.emitted.add(key)
        self.pf._emit_store(node, self.repo.tech, operation, table, method)

    def table(self, model):
        return self.models[model][0] if model in self.models else (self.repo.models[model][0] if model in self.repo.models else None)

    def edge(self, node, tfile, tsym):
        line = self.sf.line(node)
        k = (line, tfile, tsym)
        if k in self.emitted:
            return
        self.emitted.add(k)
        self.pf.facts.add("call_edge", "py@0.5", self.pf.ev(node), file=self.sf.path, line=line, target_file=tfile, target_symbol=tsym)

    # ------------------------------------------------------------------ typing
    def _enclosing_fn(self, node):
        p = node.parent
        while p is not None and p.type not in ("function_definition", "lambda"):
            p = p.parent
        while p is not None and p.type == "lambda":
            p = p.parent
            while p is not None and p.type not in ("function_definition", "lambda"):
                p = p.parent
        return p

    def _assignments(self, fn):
        if fn.start_byte in self._fn_assign:
            return self._fn_assign[fn.start_byte]
        out = {}
        for n in walk(fn):
            if n.type == "assignment":
                l, r = n.child_by_field_name("left"), n.child_by_field_name("right")
                if l is not None and r is not None and l.type == "identifier":
                    out.setdefault(self.sf.node_text(l), []).append(r)
            elif n.type == "for_statement":
                l, r = n.child_by_field_name("left"), n.child_by_field_name("right")
                if l is not None and r is not None and l.type == "identifier":
                    out.setdefault(self.sf.node_text(l), []).append(("iter", r))
        params = fn.child_by_field_name("parameters")
        for p in params.named_children if params is not None else ():
            if p.type in ("typed_parameter", "typed_default_parameter"):
                nm = next((c for c in p.named_children if c.type == "identifier"), None)
                t = p.child_by_field_name("type")
                if nm is not None and t is not None:
                    out.setdefault(self.sf.node_text(nm), []).append(("ann", t))
        self._fn_assign[fn.start_byte] = out
        return out

    def self_model(self, node):
        cls = self.repo.idx.classes.class_at(self.sf.path, self.sf.line(node))
        if cls and cls in self.models and self.models[cls][1] == self.sf.path and self.models[cls][4] == "sql":
            return [cls]
        return []

    def mtype(self, node, visiting=frozenset(), depth=0):
        """Model classes whose instance (or query) an expression stands for."""
        if node is None or depth > 14:
            return []
        key = (node.start_byte, node.end_byte, node.type)
        if key in self._cache:
            return self._cache[key]
        out = self._mtype(node, visiting, depth)
        if not visiting:
            self._cache[key] = out
        return out

    def _mtype(self, node, visiting, depth):
        t, sf = node.type, self.sf
        if t == "parenthesized_expression":
            inner = node.named_children
            return self.mtype(inner[0], visiting, depth + 1) if inner else []
        if t == "identifier":
            name = sf.node_text(node)
            if name in self.models:
                return [name] if self.models[name][4] == "sql" else []
            if name in ("self", "cls"):
                return self.self_model(node)
            if name in self.proxy:
                return self.info.loader_models(self.proxy[name])
            fn = self._enclosing_fn(node)
            if fn is None or (fn.start_byte, name) in visiting:
                return []
            out = []
            for r in self._assignments(fn).get(name, ()):
                if isinstance(r, tuple):
                    if r[0] == "ann":
                        out += [x for x in re.findall(r"\b([A-Z]\w*)\b", sf.node_text(r[1])) if x in self.models and self.models[x][4] == "sql"]
                    else:
                        out += self.mtype(r[1], visiting | {(fn.start_byte, name)}, depth + 1)
                else:
                    out += self.mtype(r, visiting | {(fn.start_byte, name)}, depth + 1)
            return list(dict.fromkeys(out))
        if t == "attribute":
            obj, attr = node.child_by_field_name("object"), node.child_by_field_name("attribute")
            if obj is None or attr is None:
                return []
            a = sf.node_text(attr)
            base = self.mtype(obj, visiting, depth + 1)
            if a == "query":
                return base
            out = []
            for m in base:
                r = self.info.relations(m).get(a)
                if r and r.target not in out:
                    out.append(r.target)
            return out
        if t == "call":
            fn = node.child_by_field_name("function")
            args = node.child_by_field_name("arguments")
            if fn is None:
                return []
            if fn.type == "identifier":
                name = sf.node_text(fn)
                if name in self.models:
                    return [name] if self.models[name][4] == "sql" else []
                if name in self.getters:
                    return self.info.loader_models(self.getters[name])
                return []
            if fn.type == "attribute":
                obj, attr = fn.child_by_field_name("object"), fn.child_by_field_name("attribute")
                meth = sf.node_text(attr) if attr is not None else ""
                # session.query(M) / session.get(M, pk) (SQLAlchemy 1.4+/2.0 primary-key lookup) before the query
                # builder's get(): the session itself is not a model
                if meth in ("query", "get") and args is not None and obj is not None and self.pf._is_session(node, sf.node_text(obj)):
                    a0 = next((c for c in args.named_children if c.type != "keyword_argument"), None)
                    return self.mtype(a0, visiting, depth + 1) if a0 is not None and a0.type == "identifier" else []
                if meth in QUERY_KEEP or meth == "save":
                    return self.mtype(obj, visiting, depth + 1)
                if obj is not None and obj.type == "identifier" and sf.node_text(obj) in self.models and self._returns_cls(sf.node_text(obj), meth):
                    return [sf.node_text(obj)]
            return []
        if t == "subscript":
            return self.mtype(node.child_by_field_name("value"), visiting, depth + 1)
        if t == "conditional_expression":
            out = []
            for c in node.named_children[:1] + node.named_children[2:]:
                out += self.mtype(c, visiting, depth + 1)
            return list(dict.fromkeys(out))
        return []

    def _class_names(self, node):
        """Capitalised identifiers in an expression, in order, without duplicates; the text of string literals
        (a LIKE pattern, a label) names no model."""
        out = []
        for c in walk(node):
            if c.type == "identifier":
                x = self.sf.node_text(c)
                if x[:1].isupper() and x not in out:
                    out.append(x)
        return out

    def _classmethod(self, model, meth):
        hit = self.info.defining_class(model, meth)
        if not hit or not any(d.startswith("@classmethod") for d in hit[1]):
            return None
        return hit, self.info.method_body(hit[0], hit[2])

    def _returns_cls(self, model, meth):
        cm = self._classmethod(model, meth)
        return bool(cm and re.search(r"\breturn\b[^\n]*\b(cls|instance|obj)\b", cm[1]) or cm and re.search(r"\breturn\s+cls\.query\b", cm[1]))

    def query_models(self, node, visiting=frozenset(), depth=0):
        """Models of a query expression: `Model.query...`, `self.query...`, a variable assigned one, `session.query(M)`."""
        if node is None or depth > 14:
            return []
        t, sf = node.type, self.sf
        if t == "call":
            fn = node.child_by_field_name("function")
            if fn is not None and fn.type == "attribute":
                meth = sf.node_text(fn.child_by_field_name("attribute"))
                obj = fn.child_by_field_name("object")
                if meth == "query" and self.pf._is_session(node, sf.node_text(obj)):
                    args = node.child_by_field_name("arguments")
                    return [x for x in self._class_names(args) if x in self.models] if args is not None else []
                if meth in QUERY_KEEP or meth in QUERY_TERMINAL:
                    return self.query_models(obj, visiting, depth + 1)
            return []
        if t == "attribute":
            if sf.node_text(node.child_by_field_name("attribute")) == "query":
                return self.mtype(node.child_by_field_name("object"), visiting, depth + 1)
            return []
        if t == "parenthesized_expression":
            inner = node.named_children
            return self.query_models(inner[0], visiting, depth + 1) if inner else []
        if t == "identifier":
            name = sf.node_text(node)
            fn = self._enclosing_fn(node)
            if fn is None or (fn.start_byte, name) in visiting:
                return []
            out = []
            for r in self._assignments(fn).get(name, ()):
                if not isinstance(r, tuple):
                    out += self.query_models(r, visiting | {(fn.start_byte, name)}, depth + 1)
            return list(dict.fromkeys(out))
        return []

    # ------------------------------------------------------------------ the pass
    def run(self):
        sf = self.sf
        has_orm = bool(self.repo.models) and any(v[4] == "sql" for v in self.models.values()) or bool(self.info.tables)
        for n in walk(sf.tree.root_node):
            t = n.type
            if t == "function_definition":
                self._function(n)
                continue
            if not has_orm or self._enclosing_fn(n) is None:
                continue
            if t == "attribute":
                self._attribute(n)
            elif t == "call":
                self._call(n)

    def _function(self, fn):
        """Guarded views run the extension's user loader; a view that dumps its result through a marshmallow schema
        reads what the schema's fields navigate."""
        sf = self.sf
        body = fn.child_by_field_name("body")
        if body is None or not body.named_children:
            return
        anchor = body.named_children[0]
        decos = self.pf._decorators_of(fn)
        exts = set()
        for name, _args in decos:
            ext = self.guards.get(name.split(".")[-1]) if name.split(".")[-1] in self.guards or name in self.guards else None
            if ext:
                exts.add(ext)
        btxt = sf.node_text(body)
        for nm, ext in self.proxy.items():
            if re.search(r"(?<![\w.])" + re.escape(nm) + r"\b", btxt):
                exts.add(ext)
        for nm, ext in list(self.getters.items()) + list(self.guards.items()):
            if re.search(r"(?<![\w.])" + re.escape(nm) + r"\s*\(", btxt):
                exts.add(ext)
        for ext in sorted(exts):
            for tf, sym in self.info.loaders.get(ext, ()):
                if (tf, sym) != (sf.path, sf.node_text(fn.child_by_field_name("name"))):
                    self.edge(anchor, tf, sym)
        # marshmallow response schemas
        schemas = []
        for name, args in decos:
            last = name.split(".")[-1]
            spec = self.sf.bindings.get(name.split(".")[0], "")
            if last == "marshal_with" and spec.startswith("flask_apispec") or last == "response" and "." in name and any(
                    v.startswith("flask_smorest") for v in sf.bindings.values()):
                for a in _split_args(args):
                    if "=" in a and not re.match(r"^schema\s*=", a):
                        continue
                    a = re.sub(r"^schema\s*=\s*", "", a)
                    s = self.schema_class(a)
                    if s:
                        schemas.append(s)
                        break
        if not schemas or not self.repo.models:
            return
        for r in walk(body):
            if r.type == "return_statement" and r.named_children and self._enclosing_fn(r) == fn:
                mdl = self.mtype(r.named_children[0])
                for s in schemas:
                    for m in mdl:
                        self.dump(r, s, m, set())

    def schema_class(self, expr):
        """(file, class) of the marshmallow schema an expression names: `S`, `S(...)`, or a module variable bound to one."""
        sf, idx = self.sf, self.repo.idx
        expr = expr.strip()
        m = re.match(r"^([\w.]+)\s*(\(.*\))?$", expr, re.S)
        if not m:
            return None
        name = m.group(1).split(".")[-1]
        files = [sf.path]
        if m.group(1).split(".")[0] in sf.bindings:
            tf, sym = idx.resolve_symbol(sf, sf.bindings[m.group(1).split(".")[0]])
            if tf:
                files.insert(0, tf)
                name = sym or name if "." not in m.group(1) else name
        for f in files:
            k = self._schema_key(f, name)
            if k:
                return k
            if m.group(2) is None and f in idx.files:   # a module variable holding a schema instance
                vm = re.search(r"^" + re.escape(name) + r"\s*=\s*([\w.]+)\s*\(", idx.files[f].text, re.M)
                if vm:
                    k = self._schema_key(f, vm.group(1).split(".")[-1])
                    if k:
                        return k
        return None

    def _schema_key(self, f, cls):
        k = self.repo.resolve_base(f, cls)
        if k and self._is_schema(k, 0):
            return k
        return None

    def _is_schema(self, key, depth):
        C = repo_classes(self.repo)
        if key not in C or depth > 8:
            return False
        info = C[key]
        if re.search(r"\b(?:\w+\.)?(Schema|SQLAlchemySchema|SQLAlchemyAutoSchema|ModelSchema)\b", info["header"]) and \
                any(v.split(":")[0].split(".")[0] in ("marshmallow", "flask_marshmallow", "marshmallow_sqlalchemy") for v in self.repo.idx.files[key[0]].bindings.values()):
            return True
        return any(self._is_schema(b, depth + 1) for b in (self.repo.resolve_base(key[0], b) for b, _g in info["bases"]) if b)

    def schema_fields(self, key, seen=()):
        """{field name: (attribute read, nested schema key or None)} of the dumped fields (not load_only)."""
        C, idx = repo_classes(self.repo), self.repo.idx
        if key not in C or key in seen:
            return {}
        info = C[key]
        out = {}
        for b, _g in reversed(info["bases"]):
            bk = self.repo.resolve_base(key[0], b)
            if bk:
                out.update(self.schema_fields(bk, seen + (key,)))
        sf = idx.files[key[0]]
        body = "\n".join(sf.lines[info["start"]:info["end"]])
        for m in re.finditer(r"^([ \t]+)(\w+)\s*=\s*((?:[\w.]+\.)?(\w+))\(", body, re.M):
            if len(m.group(1).expandtabs()) > 8 or m.group(4) in ("Meta",):
                continue
            args = _balanced(body, m.end() - 1)
            if re.search(r"\bload_only\s*=\s*True\b", args):
                out.pop(m.group(2), None)
                continue
            attr = _kw(_split_args(args), "attribute")
            attr = attr.strip("'\"") if attr else m.group(2)
            nested = None
            nm = re.search(r"\b(?:Nested|Pluck)\(\s*(?:lambda\s*:\s*)?[rbu]?['\"]?([\w.]+)['\"]?", m.group(3) + "(" + args + ")")
            if nm:
                tname = nm.group(1).split(".")[-1].rstrip("()")
                nested = key if tname == "self" else self.repo.resolve_base(key[0], tname)
            out[m.group(2)] = (attr.split(".")[0], nested)
        return out

    def dump(self, node, skey, model, seen):
        """Reads of dumping a `model` instance with schema `skey`."""
        if (skey, model) in seen or len(seen) > 12:
            return
        seen.add((skey, model))
        rels = self.info.relations(model)
        for fname, (attr, nested) in sorted(self.schema_fields(skey).items()):
            r = rels.get(attr)
            if r:
                self.emit(node, "read", self.table(r.target), "dump " + attr)
                if r.secondary:
                    self.emit(node, "read", r.secondary, "dump " + attr)
                if nested:
                    self.dump(node, nested, r.target, seen)
                continue
            hit = self.info.defining_class(model, attr)
            if hit:
                self.edge(node, hit[0][0], f"{hit[0][1]}.{attr}")

    def _attribute(self, n):
        sf = self.sf
        obj, attr = n.child_by_field_name("object"), n.child_by_field_name("attribute")
        if obj is None or attr is None:
            return
        a = sf.node_text(attr)
        p = n.parent
        if p is not None and p.type == "assignment" and p.child_by_field_name("left") == n:
            return
        # Core tables: users.c.name, users.insert()/update()/delete()/select()
        if obj.type == "identifier" and (a == "c" or a in ("insert", "update", "delete", "select")):
            tname = self.info.table_var(sf.path, sf.node_text(obj))
            if tname:
                self.emit(n, "write" if a in ("insert", "update", "delete") else "read", tname, a)
                return
        types = self.mtype(obj)
        if not types:
            return
        called = p is not None and p.type == "call" and p.child_by_field_name("function") == n
        for m in types:
            r = self.info.relations(m).get(a)
            if r:
                op = None
                if p is not None and p.type == "attribute" and p.parent is not None and p.parent.type == "call" \
                        and p.parent.child_by_field_name("function") == p:
                    op = sf.node_text(p.child_by_field_name("attribute"))
                if op in COLLECTION_WRITE:
                    if r.secondary:
                        self.emit(n, "write", r.secondary, op)
                    else:
                        self.emit(n, "write", self.table(r.target), op)
                    if not r.dynamic:
                        self.emit(n, "read", self.table(r.target), a)
                    continue
                self.emit(n, "read", self.table(r.target), a)
                if r.secondary:
                    self.emit(n, "read", r.secondary, a)
                continue
            if a in ("query", "save", "delete", "update"):
                continue                    # the store call itself (main detector / _call below)
            hit = self.info.defining_class(m, a)
            if hit and (called or any(d.startswith(("@property", "@hybrid_property", "@cached_property")) or d.endswith(".getter") for d in hit[1])):
                self.edge(n, hit[0][0], f"{hit[0][1]}.{a}")

    def _call(self, n):
        sf = self.sf
        fn = n.child_by_field_name("function")
        if fn is None or fn.type != "attribute":
            return
        obj, attr = fn.child_by_field_name("object"), fn.child_by_field_name("attribute")
        meth = sf.node_text(attr)
        args = n.child_by_field_name("arguments")
        # schema.dump(obj) / Schema().dump(obj): reads what the dumped fields navigate
        if meth == "dump" and args is not None and obj is not None and obj.type in ("identifier", "call", "attribute"):
            a0 = next((c for c in args.named_children if c.type != "keyword_argument"), None)
            skey = self.schema_class(sf.node_text(obj)) if a0 is not None else None
            if skey:
                for m in self.mtype(a0):
                    self.dump(n, skey, m, set())
        # models named in join/filter arguments of a query are read by it
        if meth in QUERY_ARGS and args is not None:
            qm = self.query_models(obj)
            if qm:
                for x in self._class_names(args):
                    if x in self.models and self.models[x][4] == "sql" and x not in qm:     # the query's own model is its own access
                        self.emit(n, "read", self.table(x), meth)
        # a query held in a variable or reached through self: run by its terminal call
        if meth in QUERY_TERMINAL and not self._inner(n):
            root = obj
            while root is not None and root.type in ("call", "attribute"):
                root = root.child_by_field_name("function") if root.type == "call" else root.child_by_field_name("object")
            rname = sf.node_text(root) if root is not None and root.type == "identifier" else None
            if rname and rname not in self.models and not self.pf._is_session(n, rname):
                for m in self.query_models(obj):
                    self.emit(n, "write" if meth in ("delete", "update") else "read", self.table(m), meth)
        # instance save()/delete()/update() on a typed expression the main detector cannot name
        if meth in ("save", "delete", "update") and obj is not None and not (obj.type == "identifier" and sf.node_text(obj) in ("self", "cls")):
            if obj.type == "identifier" and sf.node_text(obj) in self.models:
                pass
            elif not (obj.type == "identifier" and self.pf._models_for_args(n, sf.node_text(obj))):
                for m in self.mtype(obj):
                    if self.info.defining_class(m, meth) and not self.query_models(obj):
                        self.emit(n, "write", self.table(m), meth)
        # Model.classmethod(...) inherited from a mixin that queries or saves `cls`
        if obj is not None and obj.type == "identifier" and sf.node_text(obj) in self.models and self.models[sf.node_text(obj)][4] == "sql":
            m = sf.node_text(obj)
            cm = self._classmethod(m, meth)
            if cm and cm[0][0][1] != m:
                body = cm[1]
                if re.search(r"\bcls\.query\b|\bselect\(\s*cls\b|\bquery\(\s*cls\b|\bget\(\s*cls\b", body):
                    self.emit(n, "read", self.table(m), meth)
                if re.search(r"\bcls\(", body) and re.search(r"\.save\(|\bsession\.add\(", body):
                    self.emit(n, "write", self.table(m), meth)

    @staticmethod
    def _inner(n):
        p = n.parent
        return p is not None and p.type == "attribute" and p.child_by_field_name("object") == n and p.parent is not None \
            and p.parent.type == "call" and p.parent.child_by_field_name("function") == p
