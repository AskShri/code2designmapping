"""C# detector: ASP.NET Core controllers and Ardalis endpoints ([Route] tokens, [Route]-only actions
served on any verb, [HttpX], combined attribute lists, class, inherited and method [Authorize] where
Roles/Policy make it authorization, [AllowAnonymous]), minimal APIs and route groups (group-level
RequireAuthorization/AllowAnonymous across statements), Razor Pages, gRPC services, repository and
DbSet access resolved to entity tables (any DbContext subclass, through fields, parameters and
lambda parameters), ASP.NET Core Identity stores and UserManager/SignInManager access, MediatR
Send/Publish dispatch as call edges, StackExchange.Redis and IDistributedCache, gRPC channels,
HttpClient, configuration secrets and weaknesses.
Coverage statement: attribute and string literals only; conventional (table-based) MVC routes are
not expanded."""
import re
from ..index import walk
from ..model import is_secret_name, evidence
from .common import sql_table, sql_operation, manifest_engine, host_of_url, is_local, grpc_service_name, looks_like_secret_literal

DET = "csharp@0.5"
REPO_TYPES = ("IRepository", "IReadRepository", "IAsyncRepository", "IGenericRepository", "Repository", "EfRepository", "DbSet", "IMongoCollection", "IQueryable")
EF_TECH = [("UseSqlServer", "mssql"), ("UseNpgsql", "postgres"), ("UseMySql", "mysql"), ("UseSqlite", "sqlite"), ("UseCosmos", "unknown"), ("UseOracle", "sql")]
SDK_USINGS = [("Stripe", ("Stripe API", "api.stripe.com", "system")), ("Twilio", ("Twilio API", "api.twilio.com", "system")), ("SendGrid", ("SendGrid API", "api.sendgrid.com", "system")),
              ("OpenTelemetry.Exporter", ("OTLP collector", None, "system")), ("Azure.AI.OpenAI", ("Azure OpenAI", None, "llm_api")), ("OpenAI", ("OpenAI API", "api.openai.com", "llm_api")),
              ("Anthropic", ("Anthropic API", "api.anthropic.com", "llm_api")), ("Google.Cloud.AIPlatform", ("Google Vertex AI", None, "llm_api")), ("System.Net.Mail", ("SMTP mail relay", None, "system")), ("MailKit", ("SMTP mail relay", None, "system"))]
STORE_USINGS = [("StackExchange.Redis", "redis"), ("Microsoft.Extensions.Caching.StackExchangeRedis", "redis"), ("MongoDB.Driver", "mongodb"), ("Confluent.Kafka", "kafka"), ("RabbitMQ.Client", "rabbitmq"),
                ("Amazon.S3", "s3"), ("Amazon.DynamoDBv2", "dynamodb"), ("Azure.Storage.Blobs", "unknown"), ("Google.Cloud.Spanner", "unknown")]
WRITE_METHODS = re.compile(r"^(Add|AddRange|Update|UpdateRange|Delete|DeleteRange|Remove|RemoveRange|Save|SaveChanges|Insert|Upsert|Replace|Attach|Execute)", re.I)
HTTP_VERBS = ("Get", "Post", "Put", "Patch", "Delete", "Head", "Options")
MAP_RX = re.compile(r"\b(\w+)\s*\.\s*Map(Get|Post|Put|Patch|Delete|(?=\(\s*\"/))\(\s*\"([^\"]*)\"")


def _ev(sf, s, e=None, symbol=None):
    return evidence(sf, s, e, DET, symbol)


IDENTITY_BASES = ("IdentityDbContext", "IdentityUserContext", "ApiAuthorizationDbContext")
IDENTITY_TYPES = ("UserManager", "SignInManager", "RoleManager", "IUserStore", "IUserPasswordStore", "IUserEmailStore")
IDENTITY_COLUMNS = [("UserName", "string"), ("NormalizedUserName", "string"), ("Email", "string"), ("NormalizedEmail", "string"), ("EmailConfirmed", "bool"),
                    ("PasswordHash", "string"), ("SecurityStamp", "string"), ("PhoneNumber", "string"), ("TwoFactorEnabled", "bool"), ("LockoutEnd", "DateTimeOffset?")]
MEDIATOR_TYPES = ("IMediator", "ISender", "IPublisher", "Mediator")
MEDIATR_HANDLERS = ("IRequestHandler", "INotificationHandler", "IStreamRequestHandler")


def _attributes(sf, node):
    """[(name, argument text)] of the attribute lists directly on a declaration node."""
    out = []
    for al in node.children:
        if al.type != "attribute_list":
            continue
        for at in al.children:
            if at.type == "attribute":
                nm = at.child_by_field_name("name")
                name = sf.node_text(nm) if nm is not None else sf.node_text(at).split("(")[0]
                name = re.sub(r"Attribute$", "", name.split(".")[-1].strip())
                args = next((sf.node_text(c)[1:-1] for c in at.children if c.type == "attribute_argument_list"), None)
                out.append((name, args))
    return out


def _authorize_controls(attrs):
    """[(kind, name)] for [Authorize] attributes: Roles / Policy (named or positional) are authorization,
    a bare [Authorize] (or one naming only schemes) is authentication."""
    out = []
    for name, args in attrs:
        if name != "Authorize":
            continue
        a = args or ""
        r = re.search(r"\bRoles\s*=\s*(?:\"([^\"]*)\"|([\w.]+))", a)      # a literal or a constant
        p = re.search(r"\bPolicy\s*=\s*(?:\"([^\"]*)\"|([\w.]+))", a) or re.match(r"\s*(?:\"([^\"]*)\"|([A-Z]\w*(?:\.\w+)*))\s*$", a)
        if r:
            out.append(("authz", f"[Authorize(Roles={r.group(1) if r.group(1) is not None else r.group(2).split('.')[-1]})]"))
        if p:
            out.append(("authz", f"[Authorize(Policy={p.group(1) if p.group(1) is not None else p.group(2).split('.')[-1]})]"))
        if not r and not p:
            out.append(("authn", "[Authorize]"))
    return list(dict.fromkeys(out))


def _require_authorization(stmt):
    """[(kind, name)] for .RequireAuthorization(...) calls: no argument is authentication, a policy name,
    policy object or builder lambda is authorization."""
    out = []
    for m in re.finditer(r"\.\s*RequireAuthorization\s*\(", stmt):
        args = _balanced(stmt, m.end() - 1).strip()
        if not args:
            out.append(("authn", "RequireAuthorization"))
        else:
            lit = re.findall(r"\"([^\"]*)\"", args)
            roles = re.findall(r"RequireRole\(\s*\"([^\"]*)\"", args)
            label = ",".join(roles or lit) or re.sub(r"\s+", " ", args)
            out.append(("authz", f"RequireAuthorization({label[:40]})"))
    return list(dict.fromkeys(out))


def _balanced(text, open_at):
    """Text inside the parenthesis that opens at text[open_at] (string literals respected)."""
    depth, j, n, q = 0, open_at, len(text), None
    while j < n:
        ch = text[j]
        if q:
            if ch == "\\":
                j += 1
            elif ch == q:
                q = None
        elif ch in "\"'":
            q = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_at + 1:j]
        j += 1
    return text[open_at + 1:]


def _statement(text, start):
    """The statement that starts at offset `start`: up to the first ';' outside (), {} and strings."""
    depth, j, n, q = 0, start, len(text), None
    while j < n:
        ch = text[j]
        if q:
            if ch == "\\":
                j += 1
            elif ch == q:
                q = None
        elif ch in "\"'":
            q = ch
        elif ch in "({[":
            depth += 1
        elif ch in ")}]":
            depth -= 1
            if depth < 0:
                return text[start:j]
        elif ch == ";" and depth == 0:
            return text[start:j + 1]
        j += 1
    return text[start:]


def _strip_comments(text):
    """Comments blanked out, line structure kept (offsets and line numbers stay valid)."""
    def blank(m):
        return re.sub(r"[^\n]", " ", m.group(0))
    return re.sub(r"//[^\n]*|/\*.*?\*/", blank, text, flags=re.S) if "//" in text or "/*" in text else text


def _class_nodes(sf):
    """{(class name, start line): class node} for the classes of a C# file."""
    return {(sf.node_text(n.child_by_field_name("name")), sf.line(n)): n for n in walk(sf.tree.root_node)
            if n.type in ("class_declaration", "record_declaration") and n.child_by_field_name("name") is not None}


def _base_attrs(C, idx, info, depth=0, seen=None):
    """Attributes inherited from in-repo base classes, nearest first: -> [(class name, [(attr, args)], is MVC base)]."""
    seen = seen if seen is not None else set()
    out = []
    if depth > 4:
        return out
    for b, _g in info["bases"]:
        for (f, c), binfo in sorted(C.classes.items()):
            if c != b.split(".")[-1] or idx.files[f].lang != "c_sharp" or (f, c) in seen:
                continue
            seen.add((f, c))
            node = _class_nodes(idx.files[f]).get((c, binfo["start"]))
            attrs = _attributes(idx.files[f], node) if node is not None else []
            out.append((c, attrs, any(bb in ("Controller", "ControllerBase") for bb, _ in binfo["bases"])))
            out += _base_attrs(C, idx, binfo, depth + 1, seen)
    return out


def _scopes(sf, sets=None, is_ctx=None):
    """[(start, end, {parameter or local: (type, generic)})] for methods, constructors, local functions
    and lambdas, innermost first. With `sets` (DbSet property -> entity), a local built from a set
    (`var query = _context.Orders.AsQueryable();`) is an IQueryable of that entity, but only when
    `is_ctx(receiver, line, names)` says the receiver is a DbContext: `customer.Orders.Where(...)`
    on an in-memory navigation collection is no query."""
    out = []
    for n in walk(sf.tree.root_node):
        if n.type not in ("method_declaration", "constructor_declaration", "local_function_statement", "lambda_expression"):
            continue
        names = {}
        params = n.child_by_field_name("parameters")
        if params is not None:
            for p in walk(params):
                if p.type != "parameter":
                    continue
                t, nm = p.child_by_field_name("type"), p.child_by_field_name("name")
                if t is None or nm is None:
                    continue
                tm = re.match(r"([A-Za-z_][\w.]*)\s*(?:<\s*([\w.]+)[^>]*>)?", sf.node_text(t))
                if tm:
                    names[sf.node_text(nm)] = (tm.group(1).split(".")[-1], tm.group(2).split(".")[-1] if tm.group(2) else None)
        if n.type != "lambda_expression":
            for m in re.finditer(r"\bvar\s+(\w+)\s*=\s*[\w.]*\.Get(?:Required)?Service<\s*([\w.]+)(?:<\s*([\w.]+)[^>]*>)?\s*>", sf.node_text(n)):
                names.setdefault(m.group(1), (m.group(2).split(".")[-1], m.group(3).split(".")[-1] if m.group(3) else None))
            body = sf.node_text(n)
            for m in re.finditer(r"\b(?:IQueryable|IOrderedQueryable)<\s*([\w.]+)\s*>\s+(\w+)\s*=", body):
                names.setdefault(m.group(2), ("IQueryable", m.group(1).split(".")[-1]))
            if sets:
                for m in re.finditer(r"\bvar\s+(\w+)\s*=\s*(?:(\w+)\s*\.\s*)?(\w+)\s*\.\s*(?:AsQueryable|AsNoTracking|AsTracking|AsSplitQuery|Where|Include|OrderBy\w*)\b", body):
                    if m.group(3) in sets and is_ctx is not None and is_ctx(m.group(2), sf.line(n) + body[:m.start()].count("\n"), names):
                        names.setdefault(m.group(1), ("IQueryable", sets[m.group(3)]))
        if names:
            out.append((sf.line(n), sf.end_line(n), names))
    out.sort(key=lambda s: (s[1] - s[0], s[0]))
    return out


def _scope_type(scopes, line, name):
    for s, e, names in scopes:
        if s <= line <= e and name in names:
            return names[name]
    return None


class _Repo:
    def __init__(self, idx):
        self.idx = idx
        self.files = [sf for sf in idx.files.values() if sf.lang == "c_sharp" and not sf.is_test]
        text = "\n".join(sf.text for sf in self.files)
        self.idps = []         # external login providers registered on the authentication builder: (name, host, line, file)
        for sf in self.files:
            for m in re.finditer(r"\.Add(GitHub|Google|MicrosoftAccount|Facebook|Twitter|Auth0WebAppAuthentication|Okta\w*|AzureAD\w*|MicrosoftIdentityWebApp)\(", sf.text):
                self.idps.append(({"GitHub": ("GitHub", "github.com"), "Google": ("Google", "accounts.google.com"), "MicrosoftAccount": ("Microsoft identity platform", "login.microsoftonline.com"),
                                   "Facebook": ("Facebook", "www.facebook.com"), "Twitter": ("Twitter", "api.twitter.com"), "Auth0WebAppAuthentication": ("Auth0", None)}
                                  .get(m.group(1), (m.group(1), None)) + (sf.text[:m.start()].count("\n") + 1, sf.path)))
        techs = sorted({t for k, t in EF_TECH if re.search(r"\b" + k + r"\(", text)} - {"unknown", "sql"})
        self.tech = techs[0] if len(techs) == 1 else ("sql" if techs else (manifest_engine(idx) or "sql"))
        self.entities = {}   # entity type -> (file, line) from DbSet<T> declarations
        C = idx.classes
        self.contexts = {"DbContext"}    # EF Core context types: classes declaring DbSet<T> members and their subclasses
        for sf in self.files:
            # a member declaration, not a parameter (`this DbSet<T> set`) or a local
            for m in re.finditer(r"(?<![(,])(?<!\bthis)\s\bDbSet<\s*(\w+)\s*>\s+(\w+)\s*(?=[{;=])", sf.text):
                ln = sf.line_of_offset(m.start())
                self.entities.setdefault(m.group(1), (sf.path, ln, m.group(2)))
                owner = C.class_at(sf.path, ln)
                if owner:
                    self.contexts.add(owner)
        self.sets = {setname: ent for ent, (_f, _l, setname) in self.entities.items()}
        self.identity = None             # (file, line, user type) of an ASP.NET Core Identity context
        cs = sorted((k, v) for k, v in C.classes.items() if k[0] in idx.files and idx.files[k[0]].lang == "c_sharp" and not idx.files[k[0]].is_test)
        for _ in range(4):
            for (f, cls), info in cs:
                if any(b in self.contexts or re.match(r"\w*DbContext$", b) or b in IDENTITY_BASES for b, _g in info["bases"]):
                    self.contexts.add(cls)
        for (f, cls), info in cs:
            hit = next(((b, g) for b, g in info["bases"] if b in IDENTITY_BASES), None)
            if hit and self.identity is None:
                self.identity = (f, info["start"], hit[1] or "IdentityUser")
                self.sets.setdefault("Users", "AspNetUsers")
        self.ext = {}                    # query extension method -> [(file, class, element type T)]: `static X Name(this DbSet<T> q)`
        for sf in self.files:
            for m in re.finditer(r"\bstatic\s+[\w<>\[\]?., ]+?\s+(\w+)\s*\(\s*this\s+(?:DbSet|IQueryable)<\s*([\w.]+)", sf.text):
                owner = C.class_at(sf.path, sf.line_of_offset(m.start()))
                if owner and (sf.path, owner, m.group(2).split(".")[-1]) not in self.ext.get(m.group(1), ()):
                    self.ext.setdefault(m.group(1), []).append((sf.path, owner, m.group(2).split(".")[-1]))
        self.nav = {}                    # entity -> {navigation property: related entity}
        for ent, (f, _line, _set) in self.entities.items():
            ef = idx.type_file(idx.files[f], ent)
            info = idx.classes.classes.get((ef, ent)) if ef else None
            if not info:
                continue
            body = "\n".join(idx.files[ef].lines[info["start"] - 1:info["end"]])
            # auto-properties and expression-bodied (backing-field) navigations: `IReadOnlyCollection<T> Items => _items;`
            for pm in re.finditer(r"^\s*public\s+(?:virtual\s+|required\s+)*([\w<>\[\]?., ]+?)\s+(\w+)\s*(?:\{\s*get|=>)", body, re.M):
                t = pm.group(1).replace("?", "").strip()
                g = re.match(r"\w+<\s*([\w.]+)\s*>$", t)
                t = (g.group(1) if g else t).split(".")[-1].rstrip("[]")
                if t in self.entities:
                    self.nav.setdefault(ent, {})[pm.group(2)] = t
        self.mediatr = {}                # request type -> [(handler file, handler class)]
        for (f, cls), info in cs:
            for b, g in info["bases"]:
                if b in MEDIATR_HANDLERS and g:
                    self.mediatr.setdefault(g, []).append((f, cls))
        # A handler nested in a feature class (`class List { record Query; class QueryHandler }`):
        # the outer class and the namespace tell same-named requests apart.
        self.outer = {}                  # (file, class) -> innermost enclosing class name
        by_file = {}
        for (f, cls), info in cs:
            by_file.setdefault(f, []).append((cls, info))
        for f, members in by_file.items():
            if len(members) < 2:
                continue
            for cls, info in members:
                enc = [(i2["end"] - i2["start"], c2) for c2, i2 in members if c2 != cls and i2["start"] <= info["start"] and i2["end"] >= info["end"]]
                if enc:
                    self.outer[(f, cls)] = min(enc)[1]
        self.razor = "MapRazorPages" in text
        # Ardalis.Specification classes: the constructor builds the query (`Query.Include(...)`) that the
        # repository call taking the specification runs -> {class name: [file]}
        self.specs = {}
        for (f, cls), info in cs:
            if any(b in ("Specification", "SingleResultSpecification") and g for b, g in info["bases"]):
                self.specs.setdefault(cls, []).append(f)


def _aggregates(idx, repo, facts):
    """EF Core: an entity that owns a collection of another entity is saved together with those rows.
    (What an Include() loads is read per query chain, in `_includes`.)"""
    for ent, (f, line, _set) in sorted(repo.entities.items()):
        ef = idx.type_file(idx.files[f], ent)
        info = idx.classes.classes.get((ef, ent)) if ef else None
        if not info:
            continue
        esf = idx.files[ef]
        body = "\n".join(esf.text.splitlines()[info["start"] - 1:info["end"]])
        for child in sorted(repo.entities):
            if child == ent:
                continue
            props = re.findall(r"\b(?:I?List|ICollection|IReadOnlyCollection|IReadOnlyList|IEnumerable|HashSet)<\s*" + re.escape(child) + r"\s*>\??\s+(\w+)", body)
            if not props:
                continue
            ln = info["start"] + next((i for i, l in enumerate(body.splitlines()) if re.search(r"<\s*" + re.escape(child) + r"\s*>", l)), 0)
            facts.add("store_relation", DET, _ev(esf, ln), file=ef, source=ent, target=child, load="cascade_save")


def run(idx, facts):
    repo = _Repo(idx)
    if not repo.files:
        return
    _aggregates(idx, repo, facts)
    for ent, (f, line, setname) in sorted(repo.entities.items()):
        facts.add("store_access", DET, _ev(idx.files[f], line), file=f, technology=repo.tech, operation="model_definition", logical_name=ent)
        ef = idx.type_file(idx.files[f], ent)
        info = idx.classes.classes.get((ef, ent)) if ef else None
        if info:
            esf = idx.files[ef]
            fields = [{"name": m.group(2), "type": m.group(1)[:30]} for m in re.finditer(r"^\s*public\s+(?:virtual\s+|required\s+)?([\w<>\[\]?., ]+?)\s+(\w+)\s*\{\s*get", "\n".join(esf.lines[info["start"] - 1:info["end"]]), re.M)]
            if fields:
                facts.add("schema", DET, _ev(esf, info["start"], info["end"]), file=ef, name=ent, fields=fields, schema_kind="model", class_name=ent)
    if repo.identity:
        f, line, tuser = repo.identity
        facts.add("store_access", DET, _ev(idx.files[f], line), file=f, technology=repo.tech, operation="model_definition", logical_name="AspNetUsers")
        fields = [{"name": n, "type": t} for n, t in IDENTITY_COLUMNS]
        uf = idx.type_file(idx.files[f], tuser)
        uinfo = idx.classes.classes.get((uf, tuser)) if uf else None
        if uinfo:
            fields += [{"name": m.group(2), "type": m.group(1)[:30]} for m in re.finditer(r"^\s*public\s+(?:virtual\s+|required\s+)?([\w<>\[\]?., ]+?)\s+(\w+)\s*\{\s*get", "\n".join(idx.files[uf].lines[uinfo["start"] - 1:uinfo["end"]]), re.M)]
        facts.add("schema", DET, _ev(idx.files[f], line), file=f, name="AspNetUsers", fields=fields, schema_kind="model", class_name=tuser)
    _route_prefix_convention(idx, repo, facts)
    for sf in repo.files:
        _file(idx, sf, facts, repo)


def _route_prefix_convention(idx, repo, facts):
    """An MVC application-model convention that combines one prefix into every controller's route
    (`CombineAttributeRouteModel`), registered with `Conventions.Add(new X("api"))`. The prefix is
    the string literal passed to the constructor; a configuration value with a `?? "literal"`
    default counts as the literal."""
    convs = set()
    for sf in repo.files:
        text = _strip_comments(sf.text)
        for m in re.finditer(r"\bclass\s+(\w+)[^{;]*:\s*[^{;]*\bIApplicationModelConvention\b[^{;]*\{", text):
            body = _braced(text, m.end() - 1)
            if "CombineAttributeRouteModel" not in body or not re.search(r"\.\s*Controllers\b", body):
                continue
            # a convention that selects some controllers (by namespace, type, name or attributes) has no
            # service-wide scope: leave its prefix out rather than put it on every controller
            if re.search(r"\.\s*Controllers\s*\.\s*Where\s*\(|\b(?:ControllerType|ControllerTypeInfo|ControllerName|ControllerProperties)\b|\.\s*Namespace\b|\.\s*Attributes\b", body):
                continue
            if _filters_controllers(body):
                continue
            convs.add(m.group(1))
    if not convs:
        return
    for sf in sorted(repo.files, key=lambda f: f.path):
        text = _strip_comments(sf.text)
        for m in re.finditer(r"Conventions\s*\.\s*(?:Add|Insert)\s*\(\s*(?:\d+\s*,\s*)?new\s+(\w+)\s*\(", text):
            if m.group(1) not in convs:
                continue
            args = _balanced(text, m.end() - 1)
            prefix = _literal_arg(args)
            if prefix is None:
                # registered inside an extension method: `static void UseCentralRoutePrefix(this MvcOptions o,
                # IRouteTemplateProvider p) { o.Conventions.Insert(0, new RouteConvention(p)); }` -> the literal at its calls
                ext = None
                for em in re.finditer(r"\bstatic\s+[\w<>\[\]?., ]+?\s+(\w+)\s*\(\s*this\s+[\w.<>]+\s+\w+\s*,\s*[\w.<>?]+\s+(\w+)\s*\)", text[:m.start()]):
                    ext = em
                # the parameter itself, or wrapped: `new RouteConvention(new RouteAttribute(prefix))`
                if ext and re.fullmatch(r"\s*(?:new\s+(?:[\w.]+\.)?RouteAttribute\s*\(\s*)?" + re.escape(ext.group(2)) + r"\s*\)?\s*", args) \
                        and args.count("(") == args.count(")"):
                    vals = set()
                    for x in repo.files:
                        xt = _strip_comments(x.text)
                        vals |= {_literal_arg(_balanced(xt, cm.end() - 1)) for cm in re.finditer(r"\.\s*" + re.escape(ext.group(1)) + r"\s*\(", xt)}
                    vals.discard(None)
                    prefix = vals.pop() if len(vals) == 1 else None
            if prefix is not None and prefix.strip("/"):
                facts.add("global_prefix", DET, _ev(sf, sf.line_of_offset(m.start())), file=sf.path, prefix="/" + prefix.strip("/"), scope="mvc_controllers")
                return


def _filters_controllers(body):
    """Does a convention's Apply select some controllers? An `if`, `while` or `switch` test
    on the loop's controller variable -- `if (!controller.Filters.OfType<ApiControllerAttribute>().Any())
    continue;` -- decides per controller. A test that only looks at `controller.Selectors` concerns the
    selectors and keeps the convention service-wide."""
    for fm in re.finditer(r"\bforeach\s*\(\s*(?:var|[\w.<>]+)\s+(\w+)\s+in\s+[\w.]*\bControllers\s*\)", body):
        var = fm.group(1)
        for im in re.finditer(r"\b(?:if|while|switch)\s*\(", body[fm.end():]):
            cond = _balanced(body, fm.end() + im.end() - 1)
            if re.search(r"\b" + re.escape(var) + r"\b(?!\s*\.\s*Selectors\b)", cond):
                return True
    return False


def _literal_arg(args):
    """The route prefix a constructor/call argument names when it is a string literal: `"api"`,
    `new RouteAttribute("api")`, or a run-time value with a `?? "literal"` default. A literal that is
    itself an argument of another call (a configuration key) is not the prefix -> None."""
    a = args.strip()
    m = re.fullmatch(r'"([^"]*)"', a) or re.fullmatch(r'new\s+(?:[\w.]+\.)?RouteAttribute\s*\(\s*"([^"]*)"\s*\)', a) \
        or re.fullmatch(r'.*\?\?\s*"([^"]*)"', a, re.S)
    return m.group(1) if m else None


def _braced(text, open_at):
    """Text inside the brace that opens at text[open_at] (string literals respected)."""
    depth, j, n, q = 0, open_at, len(text), None
    while j < n:
        ch = text[j]
        if q:
            if ch == "\\":
                j += 1
            elif ch == q:
                q = None
        elif ch == '"':
            q = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[open_at + 1:j]
        j += 1
    return text[open_at + 1:]


def _includes(sf, facts, repo, scopes):
    """`.Include(x => x.Author)` loads the related entity's table in the same query. The chain's root
    is a DbSet (`context.Articles`), `Set<T>()`, or a value typed DbSet<T> / IQueryable<T>;
    ThenInclude continues from the entity the previous step reached."""
    if not repo.nav or ".Include(" not in sf.text:
        return
    text = _strip_comments(sf.text)
    cur, chain_root, last_end = None, None, -1
    for m in re.finditer(r"\.\s*(Include|ThenInclude)\s*\(\s*(\w+)\s*=>\s*\2\s*\.\s*(\w+)", text):
        line = sf.line_of_offset(m.start())
        same_chain = last_end >= 0 and ";" not in text[last_end:m.start()]
        if m.group(1) == "ThenInclude":
            base = cur if same_chain else None
        elif same_chain and chain_root:
            base = chain_root
        else:
            head = text[max(0, m.start() - 1500):m.start()]
            head = head[max(head.rfind(";"), head.rfind("{")) + 1:] + "."
            root = None
            for sm in re.finditer(r"\.\s*(\w+)\b(?!\s*\()|\bSet<\s*([\w.]+)\s*>|(?<![\w.])(_?\w+)\s*(?=\.)", head):
                if root is not None:
                    break
                if sm.group(1) and sm.group(1) in repo.sets:
                    root = repo.sets[sm.group(1)]
                elif sm.group(2) and sm.group(2).split(".")[-1] in repo.entities:
                    root = sm.group(2).split(".")[-1]
                elif sm.group(3):
                    t = _scope_type(scopes, line, sm.group(3))
                    if t and t[0] in ("DbSet", "IQueryable", "IIncludableQueryable") and t[1] in repo.entities:
                        root = t[1]
                    elif sm.group(3) == "Query" and t is None:
                        # Ardalis.Specification: `Query.Include(...)` inside a Specification<T> builds a query over T
                        C = repo.idx.classes
                        owner = C.class_at(sf.path, line)
                        info = C.classes.get((sf.path, owner)) if owner else None
                        g = next((g for b, g in (info or {}).get("bases", ()) if b in ("Specification", "SingleResultSpecification") and g), None)
                        if g and g.split(".")[-1] in repo.entities:
                            root = g.split(".")[-1]
            base = chain_root = root
        last_end = m.end()
        target = repo.nav.get(base, {}).get(m.group(3)) if base else None
        cur = target
        if target:
            facts.add("store_access", DET, _ev(sf, line), file=sf.path, technology=repo.tech, operation="read", logical_name=target, method="Include")


LINQ_OPS = r"(?:Where|Any|All|Select|SelectMany|OrderBy|OrderByDescending|ThenBy|ThenByDescending|Count|LongCount|First|FirstOrDefault|Single|SingleOrDefault|GroupBy|Sum|Max|Min|Average)(?:Async)?"


def _nav_filters(sf, facts, repo, scopes):
    """A navigation property used inside a LINQ lambda of a method that queries the owning entity
    (`articles.Where(x => x.Author.Username == name)`) joins the related table in that query."""
    if not repo.nav:
        return
    for n in walk(sf.tree.root_node):
        if n.type not in ("method_declaration", "local_function_statement"):
            continue
        body = sf.node_text(n)
        if "=>" not in body:
            continue
        ents = {repo.sets[m.group(1)] for m in re.finditer(r"\.\s*(\w+)\b(?!\s*\()", body) if m.group(1) in repo.sets}
        ents |= {m.group(1) for m in re.finditer(r"\b(?:DbSet|IQueryable)<\s*(\w+)\s*>", body) if m.group(1) in repo.entities}
        ents |= {m.group(1) for m in re.finditer(r"\bSet<\s*(\w+)\s*>\s*\(", body) if m.group(1) in repo.entities}
        if not ents:
            continue
        first = sf.line(n)
        hits = []
        for lm in re.finditer(r"\.\s*" + LINQ_OPS + r"\s*\(\s*(\w+)\s*=>", body):
            inner = _balanced(body, body.index("(", lm.start()))
            for um in re.finditer(r"(?<![\w.])" + re.escape(lm.group(1)) + r"\s*\.\s*(\w+)", inner):
                hits.append((um.group(1), first + body[:lm.start()].count("\n")))
        done = set()
        for _ in range(3):
            grew = False
            for prop, line in hits:
                for e in sorted(ents):
                    t = repo.nav.get(e, {}).get(prop)
                    if t and (t, line) not in done:
                        done.add((t, line))
                        facts.add("store_access", DET, _ev(sf, line), file=sf.path, technology=repo.tech, operation="read", logical_name=t, method="navigation")
                        if t not in ents:
                            ents.add(t); grew = True
            if not grew:
                break


def _namespace(sf):
    m = re.search(r"^\s*namespace\s+([\w.]+)", sf.text, re.M)
    return m.group(1) if m else ""


def _mediator_targets(idx, repo, sf, req, caller=None):
    """Handlers of a request type. Several handlers can share the short name (`Query`, `Command`
    nested in feature classes); the qualifier written at the call, then the caller's own enclosing
    classes (a bare `Query` is the one nested in the calling class), then the caller's namespace
    narrow them. With no way to tell them apart, every candidate stays."""
    parts = (req or "").split(".")
    cands = list(repo.mediatr.get(parts[-1], ()))
    if len(cands) > 1 and len(parts) == 1 and caller:
        chain, c = [], caller
        while c and c not in chain and len(chain) < 8:
            chain.append(c)
            c = repo.outer.get((sf.path, c))
        for c in chain:                    # innermost enclosing class first
            q = [h for h in cands if repo.outer.get(h) == c and h[0] == sf.path]
            if q:
                cands = q
                break
    if len(cands) > 1 and len(parts) > 1:
        q = [c for c in cands if repo.outer.get(c) == parts[-2]]
        cands = q or cands
        if len(cands) > 1 and len(parts) > 2:
            ns = ".".join(parts[:-2])
            q = [c for c in cands if _namespace(idx.files[c[0]]).endswith(ns)]
            cands = q or cands
    if len(cands) > 1:
        here = _namespace(sf)
        q = [c for c in cands if _namespace(idx.files[c[0]]) == here]
        if q:
            cands = q
        else:
            used = set(re.findall(r"^\s*using\s+([\w.]+)\s*;", sf.text, re.M))
            q = [c for c in cands if _namespace(idx.files[c[0]]) in used]
            cands = q or cands
    return cands


def _file(idx, sf, facts, repo):
    text, lines = sf.text, sf.lines
    C = idx.classes
    for spec, line, _n in sf.imports:
        hit = next((t for u, t in STORE_USINGS if spec == u or spec.startswith(u + ".")), None)
        if hit:
            facts.add("store_access", DET, _ev(sf, line), file=sf.path, technology=hit, operation="client_init", package=spec)
        sdk = next((v for u, v in SDK_USINGS if spec == u or spec.startswith(u + ".")), None)
        if sdk:
            facts.add("outbound_call", DET, _ev(sf, line), file=sf.path, protocol="smtp" if "SMTP" in sdk[0] else "https", operation="sdk_import", sdk_service=sdk[0], host=sdk[1], entity_kind=sdk[2], package=spec)
    is_program = bool(re.search(r"WebApplication\.Create(Builder)?\(|Host\.CreateDefaultBuilder\(|\.UseStartup<|IApplicationBuilder\s+\w+", text))
    if is_program:
        ln = sf.line_of_offset(re.search(r"WebApplication\.Create(Builder)?\(|Host\.CreateDefaultBuilder\(|\.UseStartup<|IApplicationBuilder\s+\w+", text).start())
        facts.add("app", DET, _ev(sf, ln), file=sf.path, framework="aspnetcore")
        facts.add("listener", DET, _ev(sf, ln), file=sf.path, port="?", tls="UseHttpsRedirection" in text or "UseHsts" in text)
        if re.search(r"FallbackPolicy\s*=|RequireAuthenticatedUser\(\)", text):
            m = re.search(r"FallbackPolicy\s*=|RequireAuthenticatedUser\(\)", text)
            facts.add("control", DET, _ev(sf, sf.line_of_offset(m.start())), file=sf.path, control_kind="authn", name="authorization fallback policy", scope="service")
        if "AllowAnyOrigin" in text:
            facts.add("weakness", DET, _ev(sf, sf.line_of_offset(text.index("AllowAnyOrigin"))), file=sf.path, weakness_kind="permissive_cors", name="CORS AllowAnyOrigin")
    if re.search(r"ServerCertificateCustomValidationCallback\s*=\s*(\([^)]*\)\s*=>\s*true|HttpClientHandler\.DangerousAcceptAnyServerCertificateValidator)", text):
        m = re.search(r"ServerCertificateCustomValidationCallback", text)
        facts.add("weakness", DET, _ev(sf, sf.line_of_offset(m.start())), file=sf.path, weakness_kind="tls_verification_disabled", name="server certificate validation callback accepts any certificate")
    # ---- MVC / API controllers, Ardalis endpoints, Razor Pages
    nodes = _class_nodes(sf)
    classes = sorted(((info["start"], info["end"], cls, info) for (f, cls), info in C.classes.items() if f == sf.path), key=lambda x: x[0])
    for start, end, cls, info in classes:
        node = nodes.get((cls, start))
        if node is None:
            continue
        own_attrs = _attributes(sf, node)
        names = {a for a, _ in own_attrs}
        inherited = _base_attrs(C, idx, info)
        endpoint = bool(re.search(r"\bEndpointBase(Async|Sync)?\b", info.get("header", "")))
        is_controller = cls.endswith("Controller") or endpoint or bool(names & {"ApiController", "Controller"}) or \
            any(b in ("Controller", "ControllerBase") for b, _ in info["bases"]) or any(mvc or {"ApiController", "Controller"} & {a for a, _ in attrs} for _c, attrs, mvc in inherited)
        is_page = repo.razor and any(b == "PageModel" for b, _ in info["bases"])
        if is_controller and "NonController" not in names:
            token = re.sub(r"Controller$", "", cls)
            rm = [a for n, a in own_attrs if n == "Route" and a and re.match(r'\s*"', a)]
            if not rm:     # [Route] on a base controller applies with the derived class's token
                rm = next(([a for n, a in attrs if n == "Route" and a and re.match(r'\s*"', a)] for _c, attrs, _m in inherited if any(n == "Route" for n, _ in attrs)), [])
            own = re.match(r'\s*"([^"]*)"', rm[-1]).group(1).replace("[controller]", token) if rm else ""
            # an application-model convention prefix combines with the controller's template unless it is absolute
            mvc = not (own.startswith("/") or own.startswith("~/"))
            facts.add("router", DET, _ev(sf, start), file=sf.path, local=cls, own_prefix=own.lstrip("~").replace("/[action]", "").replace("[action]", ""), root=True, mvc_controller=mvc)
            action_in_prefix = "[action]" in own
            class_auth = _authorize_controls(own_attrs) + [c for _c, attrs, _m in inherited for c in _authorize_controls(attrs)]
            for kind, name in list(dict.fromkeys(class_auth)):
                facts.add("control", DET, _ev(sf, start), file=sf.path, control_kind=kind, name=name, scope="router", router=cls, ordered=False)
            body = node.child_by_field_name("body")
            for mnode in (body.children if body is not None else ()):
                if mnode.type != "method_declaration":
                    continue
                attrs = _attributes(sf, mnode)
                http = [(n[4:].upper(), a) for n, a in attrs if n.startswith("Http") and n[4:] in HTTP_VERBS]
                mroute = next((re.match(r'\s*"([^"]*)"', a).group(1) for n, a in attrs if n == "Route" and a and re.match(r'\s*"', a)), None)
                if not http and mroute is not None:
                    http = [("ANY", None)]              # [Route] alone: the action answers every verb
                if not http or "NonAction" in {n for n, _ in attrs}:
                    continue
                nm = mnode.child_by_field_name("name")
                method_name = sf.node_text(nm) if nm is not None else "?"
                top, sig = sf.line(mnode), sf.line(nm) if nm is not None else sf.line(mnode)
                ctl = [facts.add("control", DET, _ev(sf, top), file=sf.path, control_kind=k, name=n, scope="route") for k, n in _authorize_controls(attrs)]
                if "ValidateAntiForgeryToken" in {n for n, _ in attrs}:
                    ctl.append(facts.add("control", DET, _ev(sf, top), file=sf.path, control_kind="csrf", name="[ValidateAntiForgeryToken]", scope="route"))
                for verb, args in http:
                    tm = re.match(r'\s*"([^"]*)"', args or "")
                    sub = tm.group(1) if tm else (mroute or "")
                    if sub.startswith("/") or sub.startswith("~/"):
                        path = sub.lstrip("~"); absolute = True
                    else:
                        path = (method_name + ("/" + sub if sub else "")) if action_in_prefix else sub
                        absolute = False
                    path = path.replace("[action]", method_name).replace("[controller]", token)
                    facts.add("entry_point", DET, _ev(sf, top, sig), file=sf.path, protocol="http", method=verb, path=path, router=cls if not absolute else f"{cls}:abs", route_controls=ctl,
                              handler_file=sf.path, handler_symbol=f"{cls}.{method_name}", handler_line=top, anonymous="AllowAnonymous" in {n for n, _ in attrs})
                    if absolute:
                        facts.add("router", DET, _ev(sf, top), file=sf.path, local=f"{cls}:abs", own_prefix="", root=True)
        elif is_page:
            m = re.search(r"(?:^|/)Pages/(.+)\.cshtml\.cs$", sf.path)
            if m:
                route = "/" + re.sub(r"(^|/)Index$", "", m.group(1))
                facts.add("router", DET, _ev(sf, start), file=sf.path, local=cls, own_prefix="", root=True)
                for kind, name in _authorize_controls(own_attrs + [a for _c, attrs, _m in inherited for a in attrs]):
                    facts.add("control", DET, _ev(sf, start), file=sf.path, control_kind=kind, name=name, scope="router", router=cls, ordered=False)
                for hm in re.finditer(r"\bpublic\s+(?:async\s+)?[\w<>\[\]?.]+\s+(On(Get|Post|Put|Delete)\w*)\s*\(", "\n".join(lines[start - 1:end])):
                    ln = start + "\n".join(lines[start - 1:end])[:hm.start()].count("\n")
                    facts.add("entry_point", DET, _ev(sf, ln), file=sf.path, protocol="http", method=hm.group(2).upper(), path=route or "/", router=cls, route_controls=[],
                              handler_file=sf.path, handler_symbol=f"{cls}.{hm.group(1)}")
    # ---- minimal APIs and route groups
    code = _strip_comments(text)
    parent, group_auth, anon_groups, groups = {}, set(), set(), set()
    for m in re.finditer(r"(?:\bvar\s+|\b[A-Z][\w<>.]*\s+)?\b(\w+)\s*=\s*(\w+)\s*\.\s*MapGroup\(\s*\"([^\"]*)\"\s*\)", code):
        g, ln = m.group(1), sf.line_of_offset(m.start(1))
        groups.add(g); parent[g] = m.group(2)
        facts.add("router", DET, _ev(sf, ln), file=sf.path, local=g, own_prefix="", root=False)
        facts.add("router_mount", DET, _ev(sf, ln), file=sf.path, parent=m.group(2), prefix=m.group(3), child_file=sf.path, child_local=g)
        stmt = _statement(code, m.start(1))
        for kind, name in _require_authorization(stmt):
            group_auth.add(g)
            facts.add("control", DET, _ev(sf, ln), file=sf.path, control_kind=kind, name=name, scope="router", router=g, ordered=False)
        if re.search(r"\.\s*AllowAnonymous\s*\(", stmt):
            anon_groups.add(g)
    for m in re.finditer(r"^\s*(\w+)\s*\.\s*(RequireAuthorization|AllowAnonymous)\s*\(", code, re.M):     # group.RequireAuthorization(); as its own statement
        g = m.group(1)
        if g not in groups:
            continue
        ln = sf.line_of_offset(m.start(2))
        if m.group(2) == "AllowAnonymous":
            anon_groups.add(g); continue
        for kind, name in _require_authorization(_statement(code, m.start(1))):
            group_auth.add(g)
            facts.add("control", DET, _ev(sf, ln), file=sf.path, control_kind=kind, name=name, scope="router", router=g, ordered=False)

    def anonymous_group(g):
        """The nearest group that decides: AllowAnonymous wins over an authorized ancestor."""
        for _ in range(10):
            if g in anon_groups:
                return True
            if g in group_auth or g not in parent:
                return False
            g = parent[g]
        return False
    code_lines = code.split("\n")          # not splitlines(): offsets must count every character
    offsets = [0]
    for cl in code_lines:
        offsets.append(offsets[-1] + len(cl) + 1)
    def is_ctx(recv, ln, names):
        """Is `recv` (None or `this`: the enclosing class) typed as an EF Core context at line ln?"""
        owner = C.class_at(sf.path, ln)
        if recv in (None, "this"):
            return owner in repo.contexts
        ft = names.get(recv) or (C.field_type(sf.path, owner, recv) if owner else None)
        return bool(ft) and (ft[0] in repo.contexts or ft[0].endswith("Context"))
    scopes = _scopes(sf, repo.sets, is_ctx)
    raw_sql = next((t for u, t in (("Npgsql", "postgres"), ("Google.Cloud.Spanner.Data", "sql"), ("Microsoft.Data.SqlClient", "mssql"), ("System.Data.SqlClient", "mssql"),
                                  ("MySqlConnector", "mysql"), ("MySql.Data", "mysql"), ("Microsoft.Data.Sqlite", "sqlite"), ("Dapper", repo.tech))
                    if re.search(r"^\s*using\s+" + re.escape(u) + r"\b", sf.text, re.M)), None)
    sql_consts = dict(re.findall(r"\bstring\s+(\w+)\s*=\s*\"(\w+)\"", sf.text)) if raw_sql else {}
    _includes(sf, facts, repo, scopes)
    _nav_filters(sf, facts, repo, scopes)
    for i, l in enumerate(lines, 1):
        s = l.strip()
        if s.startswith("//"):
            continue
        m = MAP_RX.search(code_lines[i - 1]) if i <= len(code_lines) else None
        if m:
            recv = m.group(1)
            if recv not in groups:
                key = f"minimal:{recv}"
                if key not in groups:
                    groups.add(key)
                    facts.add("router", DET, _ev(sf, i), file=sf.path, local=recv, own_prefix="", root=True)
            stmt = _statement(code, offsets[i - 1] + m.start())
            j = i + stmt.count("\n")
            ctl = []
            for kind, name in _authorize_controls([(a.group(1), a.group(2)) for a in re.finditer(r"\[\s*(Authorize)\b(?:\s*\(([^)]*)\))?", stmt)]) + _require_authorization(stmt):
                ctl.append(facts.add("control", DET, _ev(sf, i), file=sf.path, control_kind=kind, name=name, scope="route"))
            ref = re.match(r"\s*\.\s*Map\w*\(\s*\"[^\"]*\"\s*,\s*([A-Za-z_][\w.]*)\s*[,)]", stmt[len(recv):])
            handler = dict(handler_ref=ref.group(1)) if ref and ref.group(1) not in ("async", "delegate") else dict(handler_span=(i, j))
            facts.add("entry_point", DET, _ev(sf, i, j), file=sf.path, protocol="http", method=m.group(2).upper() or "ANY", path=m.group(3), router=recv, route_controls=ctl,
                      anonymous=bool(re.search(r"\.\s*AllowAnonymous\s*\(|\[\s*AllowAnonymous\b", stmt)) or anonymous_group(recv), **handler)
        m = re.search(r"\bclass\s+(\w+)[^{;]*:\s*[^{;]*\bIClaimsTransformation\b", l)
        if m:                                     # runs on every authenticated request
            facts.add("route_hook", DET, _ev(sf, i), file=sf.path, ref=f"{m.group(1)}.TransformAsync", scope="use", authenticated_only=True)
        if re.search(r"\bResults\.Challenge\(|\.ChallengeAsync\(|\bChallenge\(\s*(?:new|properties|provider|scheme)", l):
            for pname, phost, pline, pfile in repo.idps:      # the challenge hands the browser to a registered external provider
                if pfile.split("/")[0] == sf.path.split("/")[0]:
                    facts.add("outbound_call", DET, _ev(sf, i), file=sf.path, protocol="https", operation="challenge", sdk_service=pname, host=phost, entity_kind="system", package="Microsoft.AspNetCore.Authentication")
        m = re.search(r"\b(\w+)\s*\.\s*MapIdentityApi<\s*[\w.]+\s*>\s*\(", l)
        if m:                                     # ASP.NET Core Identity's built-in endpoints, relative to the receiver's prefix
            recv = m.group(1)
            if recv not in groups and f"minimal:{recv}" not in groups:
                groups.add(f"minimal:{recv}")
                facts.add("router", DET, _ev(sf, i), file=sf.path, local=recv, own_prefix="", root=True)
            for verb, path, authed in (("POST", "/register", 0), ("POST", "/login", 0), ("POST", "/refresh", 0), ("GET", "/confirmEmail", 0), ("POST", "/resendConfirmationEmail", 0),
                                       ("POST", "/forgotPassword", 0), ("POST", "/resetPassword", 0), ("POST", "/manage/2fa", 1), ("GET", "/manage/info", 1), ("POST", "/manage/info", 1)):
                ctl = [facts.add("control", DET, _ev(sf, i), file=sf.path, control_kind="authn", name="MapIdentityApi.RequireAuthorization", scope="route")] if authed else []
                facts.add("entry_point", DET, _ev(sf, i), file=sf.path, protocol="http", method=verb, path=path, router=recv, route_controls=ctl,
                          anonymous=not authed, handler_span=(i, i))
            facts.add("store_access", DET, _ev(sf, i), file=sf.path, technology=repo.tech, operation="write", logical_name="AspNetUsers", method="MapIdentityApi", package="Microsoft.AspNetCore.Identity")
        m = re.search(r"\b(\w+)\s*\.\s*MapForwarder\(\s*\"([^\"]*)\"\s*,\s*\"(\w+)://([^\"/]+)", l)
        if m:                                     # YARP: every method on the pattern is proxied to the destination
            recv = m.group(1)
            if recv not in groups and f"minimal:{recv}" not in groups:
                groups.add(f"minimal:{recv}")
                facts.add("router", DET, _ev(sf, i), file=sf.path, local=recv, own_prefix="", root=True)
            facts.add("entry_point", DET, _ev(sf, i), file=sf.path, protocol="http", method="ANY", path="/" + m.group(2).lstrip("/"), router=recv, route_controls=[],
                      anonymous=anonymous_group(recv), handler_span=(i, i))
            facts.add("outbound_call", DET, _ev(sf, i), file=sf.path, protocol=m.group(3), operation="MapForwarder", sdk_service=None, host=m.group(4), entity_kind="system", package="Yarp.ReverseProxy")
        m = re.search(r"\.MapGrpcService<\s*([\w.]+)\s*>", l)
        if m:
            svc = m.group(1).split(".")[-1]
            tf = idx.type_file(sf, svc)
            facts.add("entry_point", DET, _ev(sf, i), file=sf.path, protocol="grpc", method="grpc", path="Health" if "ealth" in svc else grpc_service_name(svc), router="<grpc>", handler_scope="class" if tf else "package", handler_file=tf, handler_class=svc)
        # ---- data access through typed fields, parameters and lambda parameters
        cls = C.class_at(sf.path, i)

        def typed(name):
            return _scope_type(scopes, i, name) or (C.field_type(sf.path, cls, name) if cls else None)
        for cm in re.finditer(r"(?<![\w.])(_?\w+)\s*\.\s*(\w+)\s*(?:<[^>]*>)?\s*\(", l):
            recv, meth = cm.group(1), cm.group(2)
            ft = typed(recv)
            if not ft:
                continue
            ftype, generic = ft
            if ftype in REPO_TYPES and generic:
                facts.add("store_access", DET, _ev(sf, i), file=sf.path, technology="mongodb" if ftype == "IMongoCollection" else repo.tech, operation="write" if WRITE_METHODS.match(meth) else "read", logical_name=generic, method=meth)
            elif ftype in ("IDistributedCache", "IDatabase", "IConnectionMultiplexer", "IMemoryCache") and re.match(r"(Get|Set|Remove|String|Hash|Key|List|Refresh)", meth):
                facts.add("store_access", DET, _ev(sf, i), file=sf.path, technology="redis" if ftype != "IMemoryCache" else "memcached", operation="write" if re.match(r"(Set|Remove|StringSet|HashSet|KeyDelete|ListPush)", meth) else "read", logical_name=None, method=meth) if ftype != "IMemoryCache" else None
            elif ftype in ("HttpClient", "IHttpClientFactory") and re.match(r"(Get|Post|Put|Delete|Send|Patch)", meth):
                um = re.search(r"\"(https?://[^\"]+)\"", l)
                if not um:                        # a typed client: AddHttpClient<T>(c => c.BaseAddress = new("http://host"))
                    if not hasattr(repo, "http_bases"):
                        repo.http_bases = {bm.group(1): bm.group(2) for x in idx.files.values() if x.lang == "c_sharp"
                                           for bm in re.finditer(r"AddHttpClient<\s*(?:\w+\s*,\s*)?(\w+)\s*>\s*\([^;]{0,400}?BaseAddress\s*=\s*new\s*(?:Uri\s*)?\(\s*\"(https?://[^\"]+)\"", x.text, re.S)}
                        # Blazor WebAssembly: BaseAddress = new Uri(builder.HostEnvironment.BaseAddress) is the page's own origin
                        repo.http_self = {bm.group(1) for x in idx.files.values() if x.lang == "c_sharp"
                                          for bm in re.finditer(r"AddHttpClient<\s*(?:\w+\s*,\s*)?(\w+)\s*>\s*\([^;]{0,400}?BaseAddress\s*=\s*new\s*(?:Uri\s*)?\(\s*[\w.]*HostEnvironment\s*\.\s*BaseAddress", x.text, re.S)}
                    if (cls or "") in repo.http_self and (cls or "") not in repo.http_bases and not re.search(r"\"https?://", l):
                        continue             # a call to the server that served the page: same origin, not an outbound dependency
                    base = repo.http_bases.get(cls or "")
                    um = re.search(r"\"(https?://[^\"]+)\"", f'"{base}"') if base else None
                host, scheme = host_of_url(um.group(1)) if um else (None, None)
                facts.add("outbound_call", DET, _ev(sf, i), file=sf.path, protocol=scheme or "unknown", operation=meth, sdk_service=None, host=host or "variable:HttpClient", entity_kind="system", package="HttpClient")
                if scheme == "http" and host and not is_local(host):
                    facts.add("weakness", DET, _ev(sf, i), file=sf.path, weakness_kind="unencrypted_transport", name=f"plain http:// to {host}")
            elif ftype in IDENTITY_TYPES and repo.identity and not re.match(r"(SignOut|GetUserId|GetUserName|GetExternalAuthenticationSchemes|IsSignedIn|GetClaimsPrincipal|Dispose)", meth):
                facts.add("store_access", DET, _ev(sf, i), file=sf.path, technology=repo.tech, logical_name="AspNetUsers", method=meth, package="Microsoft.AspNetCore.Identity",
                          operation="write" if re.match(r"(Create|Update|Delete|Add|Remove|Change|Reset|Set|Confirm|Generate|Redeem|Enable|Disable|PasswordSignIn|AccessFailed)", meth) else "read")
            elif ftype in MEDIATOR_TYPES and meth in ("Send", "Publish", "CreateStream"):
                rest = l[cm.end():]
                if not rest.strip() and i < len(lines):
                    rest = lines[i]          # the argument starts on the next line
                arg = re.match(r"\s*new\s+([\w.]+)|\s*(\w+)\s*[,)]", rest)
                req = arg.group(1) if arg and arg.group(1) else None
                if arg and arg.group(2):        # var q = new X(...); _mediator.Send(q)
                    decl = [d.group(1) for d in re.finditer(r"\b" + re.escape(arg.group(2)) + r"\s*=\s*new\s+([\w.]+)", "\n".join(lines[max(0, i - 20):i]))]
                    req = decl[-1] if decl else (_scope_type(scopes, i, arg.group(2)) or (None,))[0]
                if arg and arg.group(2) and "." not in (req or "."):
                    # the parameter's declared type with its qualifier: `Create.Command command`
                    pm = re.findall(r"\b([A-Z]\w*(?:\.\w+)+)\s+" + re.escape(arg.group(2)) + r"\s*[,)]", "\n".join(lines[max(0, i - 30):i]))
                    if pm and pm[-1].split(".")[-1] == req:
                        req = pm[-1]
                for hf, hcls in _mediator_targets(idx, repo, sf, req, cls):
                    facts.add("call_edge", DET, _ev(sf, i), file=sf.path, line=i, target_file=hf, target_symbol=f"{hcls}.Handle")
        if repo.specs and "new " in l:
            for nm in re.finditer(r"\bnew\s+(\w+)\s*\(", l):
                for hf in repo.specs.get(nm.group(1), ()):
                    facts.add("call_edge", DET, _ev(sf, i), file=sf.path, line=i, target_file=hf, target_symbol=f"{nm.group(1)}.{nm.group(1)}")
        # DbContext sets: _context.Orders.Add(...), db.Customers.ToListAsync()
        chain = l
        cont = re.match(r"\s*\.\s*\w+\s*\.\s*\w+\s*\(", l)
        if cont and i >= 2:          # a chain broken after the receiver: `context` / `.Orders.Include(...)`
            recv = re.search(r"(?<![\w.])(_?\w+)\s*$", lines[i - 2])
            if recv:
                chain = recv.group(1) + l.strip()
        elif i >= 2 and re.match(r"\s*\.\s*\w+\s*(?:<[^>]*>)?\s*\(", l):   # broken after the set: `_context.Orders` / `.Include(...)`
            tail = re.search(r"(?<![\w.])(_?\w+)\s*\.\s*(\w+)\s*$", lines[i - 2])
            if tail and tail.group(2) in repo.sets:
                chain = tail.group(1) + "." + tail.group(2) + l.strip()
        for cm in re.finditer(r"(?<![\w.])(_?\w+)\s*\.\s*(\w+)\s*\.\s*(\w+)\s*\(", chain):
            ft = typed(cm.group(1))
            ent = repo.sets.get(cm.group(2))
            if ft and ent and (ft[0] in repo.contexts or ft[0].endswith("Context")):
                for hf, hcls, et in repo.ext.get(cm.group(3), ()):       # a query extension on this set's entity: context.Orders.WithDetails()
                    if et != ent and et in repo.entities:
                        continue
                    facts.add("call_edge", DET, _ev(sf, i), file=sf.path, line=i, target_file=hf, target_symbol=f"{hcls}.{cm.group(3)}")
                facts.add("store_access", DET, _ev(sf, i), file=sf.path, technology=repo.tech, operation="write" if WRITE_METHODS.match(cm.group(3)) else "read", logical_name=ent, method=cm.group(3))
        if raw_sql:               # ADO.NET command text: Npgsql, SqlClient, Spanner, Dapper
            sm = re.search(r"\"\s*((?:SELECT|INSERT|UPDATE|DELETE)\b[^\"]*)\"?", l)
            if sm:
                sql = re.sub(r"\{(\w+)\}", lambda v: sql_consts.get(v.group(1), "{" + v.group(1) + "}"), sm.group(1))
                table = sql_table(sql)
                facts.add("store_access", DET, _ev(sf, i), file=sf.path, technology=raw_sql, operation=sql_operation(sql), logical_name=table if table and "{" not in table else None, method="raw")
        m = re.search(r"GrpcChannel\.ForAddress\(\s*([^)]+)\)", l)
        if m:
            arg = m.group(1).strip()
            host = arg.strip('"').split("://")[-1].split(":")[0] if arg.startswith('"') else None
            if host is None:
                env = re.search(r"(?:GetEnvironmentVariable|GetValue<string>)\(\s*\"([A-Z0-9_]+(?:_ADDR|_HOST|_URL|_ENDPOINT))\"", text)
                host = ("env:" + env.group(1)) if env else "variable:" + arg[:30]
            if not is_local(host):
                facts.add("outbound_call", DET, _ev(sf, i), file=sf.path, protocol="grpc", operation="grpc channel", sdk_service=None, host=host, entity_kind="system", package="grpc")
        for cm in re.finditer(r"(?:GetEnvironmentVariable|GetValue<string>|GetConnectionString)\(\s*\"([\w:]+)\"|\bConfiguration\[\s*\"([\w:]+)\"\s*\]", l):
            name = cm.group(1) or cm.group(2)
            if is_secret_name(name.replace(":", "_")) or "GetConnectionString" in cm.group(0):
                facts.add("config_value", DET, _ev(sf, i), file=sf.path, name=name, data_class="secret")
        m = re.search(r"\b(?:const|static\s+readonly)\s+string\s+(\w*(?:PASSWORD|SECRET|API_?KEY|TOKEN|PRIVATE_?KEY)\w*)\s*=\s*\"([^\"]+)\"", l, re.I)
        if m and looks_like_secret_literal(m.group(2)):
            facts.add("weakness", DET, _ev(sf, i), file=sf.path, weakness_kind="plaintext_credentials", name=f"hard-coded {m.group(1)}")
        m = re.search(r"(ConnectionMultiplexer\.Connect|AddStackExchangeRedisCache)\(", l)
        if m:
            facts.add("store_access", DET, _ev(sf, i), file=sf.path, technology="redis", operation="client_init", package="StackExchange.Redis")

