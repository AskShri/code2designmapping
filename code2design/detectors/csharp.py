"""C# detector: ASP.NET Core controllers, Ardalis endpoints and FastEndpoints endpoints (routes from Configure()) ([Route] tokens, [Route]-only actions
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
# MediatR, and the source-generated Mediator library (ICommandHandler, IQueryHandler and their stream forms)
MEDIATR_HANDLERS = ("IRequestHandler", "INotificationHandler", "IStreamRequestHandler", "ICommandHandler", "IQueryHandler", "IStreamCommandHandler", "IStreamQueryHandler")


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
            # IDbContextFactory<T>.CreateDbContext(): a context
            for m in re.finditer(r"\b(?:var|await\s+using\s+var|using\s+var)\s+(\w+)\s*=\s*(?:await\s+)?[\w.]+\s*\.\s*CreateDbContext(?:Async)?\s*\(", sf.node_text(n)):
                names.setdefault(m.group(1), ("DbContext", None))
            body = sf.node_text(n)
            ents = set((sets or {}).values())
            for m in re.finditer(r"\b(?:IQueryable|IOrderedQueryable)<\s*([\w.]+)\s*>\s+(\w+)\s*=\s*(?:(\w+)\s*\.\s*)?(\w+)?", body):
                elem = m.group(1).split(".")[-1]
                if elem not in ents and sets and m.group(4) in sets and is_ctx is not None \
                        and is_ctx(m.group(3), sf.line(n) + body[:m.start()].count("\n"), names):
                    elem = sets[m.group(4)]      # a projection of a set (IQueryable<OrderDto> q = ctx.Orders.Select(...)) queries its table
                names.setdefault(m.group(2), ("IQueryable", elem))
            if sets:
                for m in re.finditer(r"\bvar\s+(\w+)\s*=\s*(?:(\w+)\s*\.\s*)?(\w+)\s*\.\s*(?:AsQueryable|AsNoTracking|AsTracking|AsSplitQuery|Where|Include|OrderBy\w*)\b", body):
                    if m.group(3) in sets and is_ctx is not None and is_ctx(m.group(2), sf.line(n) + body[:m.start()].count("\n"), names):
                        if _materialised(_statement(body, m.start())):
                            continue             # `var x = ctx.Orders.Where(...).ToList()` is an in-memory list
                        names.setdefault(m.group(1), ("IQueryable", sets[m.group(3)]))
        if names:
            out.append((sf.line(n), sf.end_line(n), names))
    out.sort(key=lambda s: (s[1] - s[0], s[0]))
    return out


MATERIALISE_RX = re.compile(r"(?:ToList|ToArray|ToDictionary|ToHashSet|ToLookup|AsEnumerable|First|FirstOrDefault|Single|SingleOrDefault|Last|LastOrDefault"
                            r"|Count|LongCount|Any|All|Find|Sum|Min|Max|Average|ElementAt|ElementAtOrDefault|Contains|Aggregate)(?:Async)?$")


def _materialised(stmt):
    """Does the statement's top-level call chain end in a call that runs the query and returns objects or a value
    (ToList, First, Count, ...) rather than a query?"""
    flat = stmt
    for _ in range(20):
        nxt = re.sub(r"\([^()]*\)", "()", flat)
        nxt = re.sub(r"\{[^{}]*\}", "{}", nxt)
        if nxt == flat:
            break
        flat = nxt
    calls = re.findall(r"\.\s*(\w+)\s*(?:<[^<>]*>)?\s*\(\)", flat)
    return bool(calls) and bool(MATERIALISE_RX.match(calls[-1]))


def _scope_type(scopes, line, name):
    for s, e, names in scopes:
        if s <= line <= e and name in names:
            return names[name]
    return None


# ASP.NET Core Identity's EF Core model (Microsoft.AspNetCore.Identity.EntityFrameworkCore): entity type -> default table
IDENTITY_ENTITY_TABLES = {"IdentityUser": ("users", "AspNetUsers"), "IdentityRole": ("roles", "AspNetRoles"), "IdentityUserRole": ("userroles", "AspNetUserRoles"),
                          "IdentityUserClaim": ("claims", "AspNetUserClaims"), "IdentityRoleClaim": ("roleclaims", "AspNetRoleClaims"),
                          "IdentityUserToken": ("tokens", "AspNetUserTokens"), "IdentityUserLogin": ("logins", "AspNetUserLogins")}
IDENTITY_ROLE_CALL = re.compile(r"\.\s*(?:AddRoles\s*<|AddRoleManager\s*<|AddRoleStore\s*<)|\bAddIdentity\s*<\s*[\w.]+\s*,|\b(?:AddToRoles?|RemoveFromRoles?|IsInRole|GetRoles|GetUsersInRole)Async\s*\(|\bRoleManager\s*<")
IDENTITY_LOGIN_CALL = re.compile(r"\b(?:AddLogin|RemoveLogin|GetLogins|FindByLogin|GetExternalLoginInfo|ExternalLoginSignIn|UpdateExternalAuthenticationTokens)Async\s*\(")
# MediatR pipeline components: interface -> the method MediatR calls on every Send of a matching request
MEDIATR_PIPELINE = {"IPipelineBehavior": "Handle", "IStreamPipelineBehavior": "Handle", "IRequestPreProcessor": "Process", "IRequestPostProcessor": "Process"}


def _identity_tables(repo, text):
    """The Identity tables the application can reach -> {role: table name}. With a role type registered
    (AddRoles<TRole>, AddIdentity<TUser, TRole>, a context with a role type) or role APIs called, the full
    schema: users, user claims and user tokens (sign-in builds the principal from the claims and reads the
    authenticator key for two-factor), roles, user roles and role claims, and user logins when an external
    login provider is registered or login APIs are called. Without roles (AddIdentityCore<TUser>,
    IdentityUserContext) the per-user tables are folded into AspNetUsers. ToTable overrides in OnModelCreating
    (`builder.Entity<IdentityUserClaim<string>>().ToTable("UserClaims")`) rename them."""
    code = _strip_comments(text)
    header = getattr(repo, "identity_header", "")
    roles = bool(IDENTITY_ROLE_CALL.search(code))
    gm = re.search(r"\bIdentityDbContext\s*<", header)
    if gm:                              # IdentityDbContext<TUser, TRole, TKey, ...>: a role type is the second argument
        depth, top_commas = 0, 0
        for ch in header[gm.end() - 1:]:
            depth += (ch == "<") - (ch == ">")
            if depth == 0:
                break
            top_commas += ch == "," and depth == 1
        roles = roles or top_commas >= 1
    # the non-generic IdentityDbContext has a role type (IdentityRole), but like IdentityDbContext<IdentityUser> the
    # role tables are reachable only once roles are registered (AddRoles, AddIdentity<TUser, TRole>) or used
    if re.search(r"\bIdentityUserContext\s*<", header):
        roles = False                   # the user-only context has no role tables
    if not roles:
        # User-only Identity (no role type): the user store is modelled as the one AspNetUsers table; the
        # per-user rows it keeps beside it (claims, logins, tokens) are folded into it.
        out = {"users": "AspNetUsers"}
        _identity_rename(code, repo, out)
        out.update(claims=out["users"], tokens=out["users"], logins=out["users"])
        return out
    logins = bool(repo.idps) or bool(IDENTITY_LOGIN_CALL.search(code))
    out = {"users": "AspNetUsers", "claims": "AspNetUserClaims", "tokens": "AspNetUserTokens",
           "roles": "AspNetRoles", "userroles": "AspNetUserRoles", "roleclaims": "AspNetRoleClaims"}
    if logins:
        out["logins"] = "AspNetUserLogins"
    _identity_rename(code, repo, out)
    return out


# IdentityDbContext<TUser, TRole, TKey, TUserClaim, TUserRole, TUserLogin, TRoleClaim, TUserToken>: argument -> table role
IDENTITY_CONTEXT_ARGS = {0: "users", 1: "roles", 3: "claims", 4: "userroles", 5: "logins", 6: "roleclaims", 7: "tokens"}


def _identity_types(repo):
    """{entity type name: table role} for the Identity entity types: the built-in ones, the context's generic
    arguments (IdentityDbContext<AppUser, AppRole, Guid>) and in-repo classes derived from an Identity type
    (`class AppRole : IdentityRole<Guid>`)."""
    out = {k: v[0] for k, v in IDENTITY_ENTITY_TABLES.items()}
    out[repo.identity[2].split(".")[-1]] = "users"
    header = getattr(repo, "identity_header", "")
    gm = re.search(r"\b(?:IdentityDbContext|IdentityUserContext)\s*<", header)
    if gm:
        depth, args, cur = 0, [], ""
        for ch in header[gm.end() - 1:]:
            depth += (ch == "<") - (ch == ">")
            if depth == 0:
                break
            if ch == "," and depth == 1:
                args.append(cur); cur = ""
            elif depth >= 1 and not (ch == "<" and depth == 1):
                cur += ch
        args.append(cur)
        user_only = header[gm.start():gm.end()].startswith("IdentityUserContext")
        for k, a in enumerate(args):
            role = ("users", None, "claims", "logins", "tokens")[k] if user_only and k < 5 else (None if user_only else IDENTITY_CONTEXT_ARGS.get(k))
            nm = re.match(r"\s*(?:[\w.]+\.)?(\w+)", a)
            if role and nm and nm.group(1) not in ("string", "Guid", "int", "long"):
                out.setdefault(nm.group(1), role)
    for (f, c), info in repo.idx.classes.classes.items():
        if repo.idx.files.get(f) is None or repo.idx.files[f].lang != "c_sharp":
            continue
        for b, _g in info["bases"]:
            b = b.split(".")[-1]
            if b in IDENTITY_ENTITY_TABLES:
                out.setdefault(c, IDENTITY_ENTITY_TABLES[b][0])
    return out


def _identity_rename(code, repo, out):
    """ToTable overrides rename the Identity tables in `out` (role -> table): `Entity<T>().ToTable("X")` or
    `Entity<T>(b => b.ToTable("X"))` in OnModelCreating, and `builder.ToTable("X")` in an
    IEntityTypeConfiguration<T> class, for the built-in Identity types and the application's own ones."""
    types = _identity_types(repo)
    for m in re.finditer(r"\bEntity\s*<\s*([\w.]+)(?:\s*<[^<>]*>)?\s*>\s*\(", code):
        args = _balanced(code, m.end() - 1)
        tail = code[m.end() - 1 + len(args) + 2:m.end() + len(args) + 200]
        tm = re.search(r"\bToTable\s*\(\s*\"(\w+)\"", args) or re.match(r"\s*\.\s*ToTable\s*\(\s*\"(\w+)\"", tail)
        if not tm:
            continue
        role = types.get(m.group(1).split(".")[-1])
        if role in out:
            out[role] = tm.group(1)
    for m in re.finditer(r"\bclass\s+\w+[^{;]*\bIEntityTypeConfiguration\s*<\s*(?:[\w.]+\.)?(\w+)(?:\s*<[^<>]*>)?\s*>[^{;]*\{", code):
        role = types.get(m.group(1))
        if role not in out:
            continue
        body = _braced(code, m.end() - 1)
        pm = re.search(r"\bConfigure\s*\(\s*EntityTypeBuilder\s*<[^()]*>\s+(\w+)\s*\)", body)
        tm = re.search(r"\b" + re.escape(pm.group(1)) + r"\s*\.\s*ToTable\s*\(\s*\"(\w+)\"", body) if pm else None
        if tm:
            out[role] = tm.group(1)


def _identity_access(repo, ftype, meth):
    """[(table, operation)] that a UserManager / SignInManager / RoleManager / user store call touches."""
    t = repo.id_tbl
    m = re.sub(r"Async$", "", meth)
    # Generate*Token builds a data-protection token from the security stamp and stores nothing; only new recovery
    # codes are written (to the user tokens)
    write = bool(re.match(r"(Create|Update|Delete|Add|Remove|Change|Reset|Set|Confirm|Redeem|Enable|Disable|PasswordSignIn|AccessFailed|Replace)", m)) \
        or m == "GenerateNewTwoFactorRecoveryCodes"
    op = "write" if write else "read"
    principal = [("users", "read"), ("claims", "read"), ("userroles", "read"), ("roles", "read"), ("roleclaims", "read")]
    if ftype == "RoleManager":
        out = [("roles", op)] + ([("roleclaims", op)] if "Claim" in m else [])
    elif ftype == "SignInManager":
        if re.match(r"(PasswordSignIn|SignIn|SignInWithClaims|RefreshSignIn|CreateUserPrincipal|ValidateSecurityStamp|TwoFactor\w*SignIn|ExternalLoginSignIn)$", m):
            out = principal + ([("users", "write")] if m == "PasswordSignIn" else [])
            if m in ("PasswordSignIn", "TwoFactorAuthenticatorSignIn", "TwoFactorRecoveryCodeSignIn", "TwoFactorSignIn"):
                out.append(("tokens", "write" if "RecoveryCode" in m else "read"))
            if m == "ExternalLoginSignIn":
                out.append(("logins", "read"))
        else:
            out = [("users", op)]
    else:
        out = []
        if "Claim" in m:
            out.append(("claims", op))
        if re.search(r"Role", m):
            out += [("userroles", op), ("roles", "read")]
        if "Login" in m:
            out.append(("logins", op))
        if re.search(r"AuthenticatorKey|RecoveryCode|AuthenticationToken", m):
            out.append(("tokens", op))
        if not out or not re.match(r"(Get|IsInRole)", m):
            out.insert(0, ("users", op))
    return list(dict.fromkeys((t[r], o) for r, o in out if r in t))


def _mediatr_pipeline(repo, cs):
    """MediatR pipeline behaviours and pre/post-processors -> [(file, class, method, request type or None, stream)].
    Open generics run on every Send once registered (AddOpenBehavior, AddOpenRequestPreProcessor,
    AddOpenRequestPostProcessor, AddOpenStreamBehavior, AddBehavior or services.AddX(typeof(IPipelineBehavior<,>),
    typeof(X<,>))); a closed one (`IPipelineBehavior<CreateOrder, int>`) only for its request type. MediatR's
    assembly scan registers closed pre/post-processors by itself; behaviours always need a registration."""
    registered = {}                  # class -> {project directory of a file that registers it}
    scanned = False
    for sf in repo.files:
        if "Add" not in sf.text:
            continue
        code = _strip_comments(sf.text)
        proj = repo.project_of(sf.path)
        for m in re.finditer(r"\b(?:AddOpenBehavior|AddOpenStreamBehavior|AddOpenRequestPreProcessor|AddOpenRequestPostProcessor|AddBehavior|AddStreamBehavior|AddRequestPreProcessor|AddRequestPostProcessor"
                             r"|Add(?:Transient|Scoped|Singleton))\s*(<[^;()]*>)?\s*\(", code):
            args = _balanced(code, m.end() - 1)
            if m.group(0).lstrip().startswith(("AddTransient", "AddScoped", "AddSingleton")) and not re.search(r"\b(?:IPipelineBehavior|IStreamPipelineBehavior|IRequestPreProcessor|IRequestPostProcessor)\b", (m.group(1) or "") + args):
                continue
            # the generic arguments (`AddTransient<IPipelineBehavior<A, B>, X>()`) and every `typeof(X<,>)` argument
            for c in set(re.findall(r"\w+", m.group(1) or "")) | set(re.findall(r"\btypeof\s*\(\s*(?:\w+\.)*(\w+)", args)):
                registered.setdefault(c, set()).add(proj)
        scanned = scanned or bool(re.search(r"\bAddMediatR\s*\(", code))
    out = []
    for (f, cls), info in cs:
        header = info.get("header", "")
        pm = re.match(r"\s*<([^>]*)>", header)
        params = set(re.findall(r"\w+", pm.group(1))) if pm else set()
        for b, g in info["bases"]:
            meth = MEDIATR_PIPELINE.get(b)
            if not meth:
                continue
            req = None if (g is None or g in params) else g.split(".")[-1]
            # `where TRequest : ICommand<TResponse>`: the container closes the open behaviour only for requests
            # that satisfy the constraint
            cons = ()
            if req is None and g:
                cm = re.search(r"\bwhere\s+" + re.escape(g) + r"\s*:\s*(.*?)(?=\bwhere\b|$)", header, re.S)
                if cm:
                    cons = tuple(c for c in (re.match(r"\s*(?:[\w.]+\.)?(\w+)", x).group(1) for x in re.split(r",(?![^<>]*>)", cm.group(1)) if re.match(r"\s*[\w.]", x))
                                 if c not in ("class", "struct", "notnull", "unmanaged", "new"))
            processor = b in ("IRequestPreProcessor", "IRequestPostProcessor")
            if cls in registered or (processor and req is not None and scanned):
                projs = frozenset(registered[cls]) if cls in registered and None not in registered[cls] else None
                out.append((f, cls, meth, req, b == "IStreamPipelineBehavior", cons, projs))
    return out


def _pipeline_applies(repo, sf, req, cons, projs):
    """Does a registered pipeline component run around a Send of `req` from file `sf`? Only in a host that
    registers it (the registering project is the host or one it references), and, for a constrained open
    behaviour, only when the request type satisfies the in-repo constraint types. Unknown -> it runs."""
    if projs is not None and not repo.runs_with(sf.path, projs):
        return False
    if cons and req:
        known = getattr(repo, "_bases_by_name", None)
        if known is None:                # C# type name -> its direct base names
            known = repo._bases_by_name = {}
            for (f, c), info in repo.idx.classes.classes.items():
                if repo.idx.files.get(f) is not None and repo.idx.files[f].lang == "c_sharp":
                    known.setdefault(c, set()).update(b.split(".")[-1] for b, _g in info["bases"])
        if req not in known:
            return True
        bases, todo = set(), [req]
        while todo and len(bases) < 200:
            for b in known.get(todo.pop(), ()):
                if b not in bases:
                    bases.add(b); todo.append(b)
        return all(c in bases or c == req for c in cons if c in known)
    return True


def _dbset_members(sf):
    """[(entity type, member name, line, declared in an interface)] for `DbSet<T>` properties and fields declared directly in a class body,
    T not a type parameter of that class."""
    out = []
    for n in walk(sf.tree.root_node):
        if n.type not in ("property_declaration", "field_declaration"):
            continue
        if n.type == "property_declaration":
            t, nm = n.child_by_field_name("type"), n.child_by_field_name("name")
            decls = [nm] if nm is not None else []
        else:
            vd = next((c for c in n.children if c.type == "variable_declaration"), None)
            t = vd.child_by_field_name("type") if vd is not None else None
            decls = [c.child_by_field_name("name") or next((x for x in c.children if x.type == "identifier"), None)
                     for c in (vd.children if vd is not None else ()) if c.type == "variable_declarator"]
        if t is None:
            continue
        tm = re.fullmatch(r"(?:[\w.]+\.)?DbSet\s*<\s*(\w+)\s*>\s*\??", sf.node_text(t))
        if not tm:
            continue
        cls = n.parent.parent if n.parent is not None and n.parent.type == "declaration_list" else None
        if cls is None or cls.type not in ("class_declaration", "record_declaration", "struct_declaration", "interface_declaration"):
            continue
        tps = next((c for c in cls.children if c.type == "type_parameter_list"), None)
        if tps is not None and tm.group(1) in re.findall(r"\w+", sf.node_text(tps)):
            continue
        for d in decls:
            if d is not None:
                out.append((tm.group(1), sf.node_text(d), sf.line(n), cls.type == "interface_declaration"))
    return out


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
        self.declared = {}   # entity type -> {(file, context class)} declaring a DbSet of it
        C = idx.classes
        self.contexts = {"DbContext"}    # EF Core context types: classes declaring DbSet<T> members and their subclasses
        for sf in self.files:
            if "DbSet" not in sf.text:
                continue
            # a member declaration (property or field of a class), not a parameter (`this DbSet<T> set`), a local,
            # a cast or a set of one of the enclosing class's type parameters (`DbSet<TEntity>` in a generic helper)
            for ent, setname, ln, iface in _dbset_members(sf):
                self.entities.setdefault(ent, (sf.path, ln, setname))
                owner = C.class_at(sf.path, ln)
                if owner:
                    self.contexts.add(owner)
                    if not iface:            # an abstraction over the context: its engine is the implementation's
                        self.declared.setdefault(ent, set()).add((sf.path, owner))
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
                self.identity_header = info.get("header", "")
        self.id_tbl = _identity_tables(self, text) if self.identity else {}
        self.alias = {}                  # Identity entity type (AppUser, AppRole) -> its Identity table
        if self.identity:
            self.sets.setdefault("Users", self.id_tbl["users"])
            self.alias = {t: self.id_tbl[r] for t, r in _identity_types(self).items() if r in self.id_tbl}
        self._projects(idx)
        self.ent_tech, self.id_tech = self._engines(cs)
        self.pipeline = _mediatr_pipeline(self, cs)
        self.ext = {}                    # query extension method -> [(file, class, element type T)]: `static X Name(this DbSet<T> q)`
        for sf in self.files:
            for m in re.finditer(r"\bstatic\s+[\w<>\[\]?., ]+?\s+(\w+)\s*\(\s*this\s+(?:DbSet|IQueryable)<\s*([\w.]+)", sf.text):
                owner = C.class_at(sf.path, sf.line_of_offset(m.start()))
                if owner and (sf.path, owner, m.group(2).split(".")[-1]) not in self.ext.get(m.group(1), ()):
                    self.ext.setdefault(m.group(1), []).append((sf.path, owner, m.group(2).split(".")[-1]))
        self.nav = {}                    # entity -> {navigation property: related entity}
        self.coll_nav = set()            # (entity, navigation) pairs that are collections
        for ent, (f, _line, _set) in self.entities.items():
            ef = idx.type_file(idx.files[f], ent)
            info = idx.classes.classes.get((ef, ent)) if ef else None
            if not info:
                continue
            body = "\n".join(idx.files[ef].lines[info["start"] - 1:info["end"]])
            # auto-properties and expression-bodied (backing-field) navigations: `IReadOnlyCollection<T> Items => _items;`
            for pm in re.finditer(r"(?:^\s*|[{;}]\s*)public\s+(?:virtual\s+|required\s+)*([\w<>\[\]?., ]+?)\s+(\w+)\s*(?:\{\s*get|=>)", body, re.M):   # one-line classes too
                t = pm.group(1).replace("?", "").strip()
                g = re.match(r"\w+<\s*([\w.]+)\s*>$", t)
                t = (g.group(1) if g else t).split(".")[-1].rstrip("[]")
                if t in self.entities or t in self.alias:
                    self.nav.setdefault(ent, {})[pm.group(2)] = t
                    if g or pm.group(1).replace("?", "").strip().endswith("[]"):
                        self.coll_nav.add((ent, pm.group(2)))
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

    def _engines(self, cs):
        """The database engine per EF Core context rather than per repository: the provider calls (UseSqlServer,
        UseSqlite, ...) inside each `AddDbContext<T>` / `AddDbContextFactory<T>` / `AddDbContextPool<T>` registration
        and the context's own OnConfiguring override, bound to T (and its in-repo base contexts) in the projects the
        registering project references; same-named contexts in unrelated projects stay apart. Several providers for
        one context (a configuration branch) -> "sql"; none found -> the context project's EF Core provider package,
        then the repository-wide guess. -> ({entity type: engine}, engine of the Identity context or None)"""
        import os
        C = self.idx.classes
        bases = {}
        for (f, cls), info in cs:
            bases.setdefault(cls, set()).update(b.split(".")[-1] for b, _g in info["bases"])
        regs = []                        # (registering project, context name, {engine})
        for sf in self.files:
            if "DbContext" not in sf.text:
                continue
            code = _strip_comments(sf.text)
            for m in re.finditer(r"\bAdd(?:DbContext|DbContextFactory|DbContextPool|PooledDbContextFactory)\s*<([^<>()]*)>\s*\(", code):
                args = _balanced(code, m.end() - 1)
                techs = {t for k, t in EF_TECH if re.search(r"\b" + k + r"\s*\(", args)}
                if not techs:
                    continue
                name = m.group(1).split(",")[-1].strip().split(".")[-1]
                names, todo = {name}, [name]
                while todo and len(names) < 10:
                    for b in bases.get(todo.pop(), ()):
                        if b not in names and b in self.contexts and b != "DbContext":
                            names.add(b); todo.append(b)
                for n in names:
                    regs.append((self.project_of(sf.path), n, techs))
        pkgs = {"Microsoft.EntityFrameworkCore.SqlServer": "mssql", "Microsoft.EntityFrameworkCore.Sqlite": "sqlite", "Npgsql.EntityFrameworkCore.PostgreSQL": "postgres",
                "Pomelo.EntityFrameworkCore.MySql": "mysql", "MySql.EntityFrameworkCore": "mysql", "Oracle.EntityFrameworkCore": "sql"}
        pkg_cache = {}

        def project_pkg(proj):
            if proj not in pkg_cache:
                found = set()
                for p in getattr(self.idx, "config_files", ()):
                    if p.endswith(".csproj") and os.path.dirname(p) == proj:
                        try:
                            with open(os.path.join(self.idx.root, p), encoding="utf-8", errors="replace") as fh:
                                xml = fh.read()
                        except OSError:
                            xml = ""
                        found |= {t for k, t in pkgs.items() if re.search(r"<PackageReference\s+Include\s*=\s*\"" + re.escape(k) + r"\"", xml)}
                pkg_cache[proj] = found
            return pkg_cache[proj]

        def ctx_tech(f, cls):
            proj = self.project_of(f)
            techs = set()
            for rp, n, t in regs:
                if n == cls and (rp is None or proj is None or proj in self.proj_closure.get(rp, {rp})):
                    techs |= t
            info = C.classes.get((f, cls))
            if info:
                body = "\n".join(self.idx.files[f].lines[info["start"] - 1:info["end"]])
                om = re.search(r"\bOnConfiguring\s*\(", body)
                if om:
                    techs |= {t for k, t in EF_TECH if re.search(r"\b" + k + r"\s*\(", body[om.end():])}
            if not techs and proj is not None:
                techs = project_pkg(proj)
            if not techs:
                return None
            return next(iter(techs)) if len(techs) == 1 else "sql"
        out = {}
        for ent, owners in self.declared.items():
            ts = {ctx_tech(f, c) for f, c in owners}
            if None in ts:
                continue                 # one of its contexts is undecided: keep the repository-wide guess
            out[ent] = ts.pop() if len(ts) == 1 else "sql"
        idt = ctx_tech(self.identity[0], C.class_at(self.identity[0], self.identity[1])) if self.identity else None
        return out, idt

    def _projects(self, idx):
        """.csproj projects: directory -> the project directories it references (transitively, itself included), and
        the hosts (projects with a program entry point) that run them."""
        import os
        dirs = {}
        for p in getattr(idx, "config_files", ()):
            if not p.endswith(".csproj"):
                continue
            d = os.path.dirname(p)
            try:
                with open(os.path.join(idx.root, p), encoding="utf-8", errors="replace") as fh:
                    xml = fh.read()
            except OSError:
                xml = ""
            refs = set()
            for rm in re.finditer(r"<ProjectReference\s+Include\s*=\s*\"([^\"]+)\"", xml):
                target = os.path.normpath(os.path.join(d, rm.group(1).replace("\\", "/"))).replace(os.sep, "/")
                refs.add(os.path.dirname(target) if target != "." else "")
            dirs.setdefault(d, set()).update(refs)
        closure = {}
        for d in dirs:
            seen, todo = {d}, [d]
            while todo:
                for r in dirs.get(todo.pop(), ()):
                    if r not in seen:
                        seen.add(r); todo.append(r)
            closure[d] = seen
        self.proj_closure = closure
        hosts = {self.project_of(sf.path) for sf in self.files
                 if re.search(r"WebApplication\.Create(?:Slim)?(?:Builder)?\(|Host\.Create(?:Default|Application)Builder\(|\.UseStartup<|\bstatic\s+(?:async\s+)?\S+\s+Main\s*\(", sf.text)}
        hosts.discard(None)
        self.proj_hosts = hosts or set(closure)

    def project_of(self, path):
        """The directory of the nearest .csproj above `path`, or None."""
        best = None
        for d in getattr(self, "proj_closure", ()):
            if (d == "" or path.startswith(d + "/")) and (best is None or len(d) > len(best)):
                best = d
        return best

    def runs_with(self, path, projs):
        """Is code registered in one of the projects `projs` part of a host that runs the code in `path`?"""
        if not self.proj_closure:
            return True
        s = self.project_of(path)
        if s is None:
            return True
        hosts = [h for h in self.proj_hosts if s in self.proj_closure.get(h, ())]
        if not hosts:
            return True                  # no host found that runs this project: unknown
        return any(r in self.proj_closure.get(h, ()) for h in hosts for r in projs)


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
            if _cascade_delete(idx, repo, ent, child, props):
                facts.add("store_relation", DET, _ev(esf, ln), file=ef, source=ent, target=child, load="cascade_delete")


def _delete_config(repo):
    """The model configuration that decides delete behaviour, read once per repository:
    -> ([(file, offset, owner entity or None, statement, OnDelete behaviour or None, IsRequired flag or None)],
        [(file, offset, behaviour)] of model-wide `fk.DeleteBehavior = DeleteBehavior.X` loops over GetForeignKeys()).
    The owner entity is the type the statement configures: `Entity<X>()` in the statement, the enclosing
    `Entity<X>(b => ...)` call, the enclosing `IEntityTypeConfiguration<X>` class, or an `EntityTypeBuilder<X>`
    parameter before it."""
    if getattr(repo, "_delete_cfg", None) is not None:
        return repo._delete_cfg
    stmts, defaults = [], []
    for x in repo.files:
        t = x.text
        if "OnDelete" not in t and "IsRequired" not in t and "DeleteBehavior" not in t:
            continue
        code = _strip_comments(t)
        if "GetForeignKeys" in code:
            for dm in re.finditer(r"\.\s*DeleteBehavior\s*=\s*(?:[\w.]+\.)?DeleteBehavior\s*\.\s*(\w+)", code):
                defaults.append((x.path, dm.start(), dm.group(1)))
        calls = []                   # Entity<X>(...) spans: a lambda configuring X inside the parentheses
        for em in re.finditer(r"\bEntity\s*<\s*(?:[\w.]+\.)?(\w+)\s*>\s*\(", code):
            calls.append((em.end() - 1, em.end() + len(_balanced(code, em.end() - 1)), em.group(1)))
        confs = []                   # IEntityTypeConfiguration<X> class bodies
        for cm in re.finditer(r"\bclass\s+\w+[^{;]*\bIEntityTypeConfiguration\s*<\s*(?:[\w.]+\.)?(\w+)\s*>[^{;]*\{", code):
            confs.append((cm.end() - 1, cm.end() + len(_braced(code, cm.end() - 1)), cm.group(1)))
        builders = [(bm.start(), bm.group(1)) for bm in re.finditer(r"\bEntityTypeBuilder\s*<\s*(?:[\w.]+\.)?(\w+)\s*>", code)]
        for m in re.finditer(r"\bOnDelete\s*\(\s*(?:[\w.]+\.)?DeleteBehavior\s*\.\s*(\w+)|\bIsRequired\s*\(\s*(true|false)?\s*\)", code):
            start = max(code.rfind(";", 0, m.start()), code.rfind("{", 0, m.start()), code.rfind("}", 0, m.start())) + 1
            stmt = code[start:m.end()]
            own = re.findall(r"\bEntity\s*<\s*(?:[\w.]+\.)?(\w+)\s*>", stmt)
            owner = own[-1] if own else None
            if owner is None:
                inner = [c for c in calls if c[0] < m.start() <= c[1]]
                owner = max(inner)[2] if inner else None
            if owner is None:
                inner = [c for c in confs if c[0] < m.start() <= c[1]]
                owner = max(inner)[2] if inner else None
            if owner is None:
                prev = [b for b in builders if b[0] < m.start()]
                owner = prev[-1][1] if prev else None
            stmts.append((x.path, m.start(), owner, stmt, m.group(1), (m.group(2) != "false") if m.group(0).startswith("IsRequired") else None))
    repo._delete_cfg = (stmts, defaults)
    return repo._delete_cfg


def _cascade_delete(idx, repo, parent, child, coll_navs):
    """EF Core's delete behaviour for the relationship parent (1) -> child (many): Cascade by convention when the
    dependent's foreign key is required -- a non-nullable value-type `<Nav>Id` / `<Parent>Id` / `<Parent>Key`
    property, or [Required] / IsRequired() on it or its reference navigation -- and ClientSetNull (no database
    cascade) when it is optional or a shadow property. OnDelete(DeleteBehavior.X) on this relationship in the
    model configuration overrides the convention, and a model-wide `fk.DeleteBehavior = DeleteBehavior.X` loop
    over GetForeignKeys() overrides both when it runs later (or nothing specific is configured)."""
    cf = idx.type_file(idx.files[repo.entities[child][0]], child)
    info = idx.classes.classes.get((cf, child)) if cf else None
    if not info:
        return False
    body = "\n".join(idx.files[cf].lines[info["start"] - 1:info["end"]])
    refs = [m.group(1) for m in re.finditer(r"\bpublic\s+(?:virtual\s+|required\s+)*(?:[\w.]+\.)?" + re.escape(parent) + r"\??\s+(\w+)\s*\{", body)]
    stmts, defaults = _delete_config(repo)

    def nav(kind, stmt):
        """Members named by HasOne/HasMany/WithOne/WithMany lambdas (or strings) and their generic types."""
        names = set(re.findall(r"\b" + kind + r"\s*\(\s*(?:\w+\s*=>\s*\w+\s*\.\s*(\w+)|\"(\w+)\")", stmt))
        types = set(re.findall(r"\b" + kind + r"\s*<\s*(?:[\w.]+\.)?(\w+)\s*>", stmt))
        return {a or b for a, b in names}, types

    def configures(owner, stmt):
        """Does the statement configure the parent -> child relationship?"""
        has_one, has_one_t = nav("HasOne", stmt)
        has_many, has_many_t = nav("HasMany", stmt)
        with_many, _ = nav("WithMany", stmt)
        with_one, _ = nav("WithOne", stmt)
        if owner == child and (has_one & set(refs) or parent in has_one_t):
            return not with_many or bool(with_many & set(coll_navs))
        if owner == parent and (has_many & set(coll_navs) or child in has_many_t):
            return not with_one or bool(with_one & set(refs))
        if owner is None:            # the configured type is unknown: both ends must name this relationship
            return bool((has_one & set(refs) and (with_many & set(coll_navs) or not with_many))
                        or (has_many & set(coll_navs) and (with_one & set(refs) or not with_one)))
        return False

    required, explicit = None, None
    for f, off, owner, stmt, behaviour, req in stmts:
        if not configures(owner, stmt):
            continue
        if behaviour:
            explicit = (f, off, behaviour)
            break
        if req is not None and re.search(r"\b(?:HasOne|HasMany|WithOne|WithMany|HasForeignKey)\b", stmt):
            required = req
    if defaults:
        f, off, behaviour = defaults[-1]
        if explicit is None or (explicit[0] == f and off > explicit[1]):
            return behaviour in ("Cascade", "ClientCascade")
    if explicit is not None:
        return explicit[2] in ("Cascade", "ClientCascade")
    if required is not None:
        return required
    fks = [n + "Id" for n in refs] + [parent + "Id", parent + "Key"]
    for fk in fks:
        fm = re.search(r"((?:\[[^\]]*\]\s*)*)\bpublic\s+(?:virtual\s+|required\s+)*([\w.]+\??)\s+" + re.escape(fk) + r"\s*\{", body)
        if fm:
            t = fm.group(2)
            if "Required" in fm.group(1) or "required " in fm.group(0):
                return True
            return not t.endswith("?") and t in ("int", "long", "short", "byte", "Guid", "Int32", "Int64", "Int16", "decimal", "DateTime", "uint", "ulong")
    for r in refs:                   # a shadow foreign key: required only when the navigation is
        if re.search(r"\[Required\][^;{]*\b" + re.escape(r) + r"\s*\{|\brequired\s+(?:[\w.]+\.)?" + re.escape(parent) + r"\s+" + re.escape(r) + r"\b", body):
            return True
    return False


def run(idx, facts):
    repo = _Repo(idx)
    if not repo.files:
        return
    first = len(facts.facts)
    _aggregates(idx, repo, facts)
    for ent, (f, line, setname) in sorted(repo.entities.items()):
        if ent in repo.alias:
            continue                     # DbSet<AppUser>: the Identity user table, modelled below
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
        for table in dict.fromkeys(repo.id_tbl.values()):
            facts.add("store_access", DET, _ev(idx.files[f], line), file=f, technology=repo.tech, operation="model_definition", logical_name=table)
        fields = [{"name": n, "type": t} for n, t in IDENTITY_COLUMNS]
        uf = idx.type_file(idx.files[f], tuser)
        uinfo = idx.classes.classes.get((uf, tuser)) if uf else None
        if uinfo:
            fields += [{"name": m.group(2), "type": m.group(1)[:30]} for m in re.finditer(r"^\s*public\s+(?:virtual\s+|required\s+)?([\w<>\[\]?., ]+?)\s+(\w+)\s*\{\s*get", "\n".join(idx.files[uf].lines[uinfo["start"] - 1:uinfo["end"]]), re.M)]
        facts.add("schema", DET, _ev(idx.files[f], line), file=f, name=repo.id_tbl["users"], fields=fields, schema_kind="model", class_name=tuser)
    _route_prefix_convention(idx, repo, facts)
    _deferred_events(idx, repo, facts)
    for sf in repo.files:
        _file(idx, sf, facts, repo)
    id_tables = set(repo.id_tbl.values())
    for f in facts.facts[first:]:            # the engine of the context that declares the entity (or the Identity context)
        if f.get("detector") != DET or f["kind"] != "store_access" or f.get("technology") != repo.tech:
            continue
        name = f.get("logical_name")
        if name in repo.alias or name in id_tables:
            if repo.id_tech:
                f["technology"] = repo.id_tech
        elif name in repo.ent_tech:
            f["technology"] = repo.ent_tech[name]
    if repo.alias:                       # the Identity entity types are their Identity tables
        for f in facts.facts[first:]:
            if f.get("detector") != DET:
                continue
            if f["kind"] == "store_access" and f.get("logical_name") in repo.alias:
                f["logical_name"] = repo.alias[f["logical_name"]]
            elif f["kind"] == "store_relation":
                f["source"] = repo.alias.get(f["source"], f["source"])
                f["target"] = repo.alias.get(f["target"], f["target"])


DOMAIN_EVENT_REGISTRATION = ("RegisterDomainEvent", "AddDomainEvent", "RaiseDomainEvent")


def _deferred_events(idx, repo, facts):
    """Domain events raised inside an entity and published after SaveChanges: an EF Core SaveChangesInterceptor
    registered with AddInterceptors, or a context's SaveChanges override, that reads the tracked entities'
    events (`ChangeTracker.Entries<TBase>()` ... `.DomainEvents`) and hands them to the mediator. Each
    `new TEvent(...)` given to the entity's event-registration method (a method of the in-repo base TBase that adds
    its argument to a collection, or the shared-kernel conventions RegisterDomainEvent / AddDomainEvent /
    RaiseDomainEvent when TBase is a library type) is then a deferred Publish of TEvent: a call edge from the
    enclosing method to each notification handler of TEvent, in the hosts that run the dispatcher."""
    C = idx.classes
    dispatchers, bases = set(), set()    # projects with a dispatcher, tracked base types
    registered = "\n".join(_strip_comments(x.text) for x in repo.files if "AddInterceptors" in x.text)
    for sf in repo.files:
        if "ChangeTracker" not in sf.text:
            continue
        code = _strip_comments(sf.text)
        for (f, cls), info in C.classes.items():
            if f != sf.path:
                continue
            interceptor = any(b == "SaveChangesInterceptor" for b, _g in info["bases"])
            if interceptor and not re.search(r"\b" + re.escape(cls) + r"\b", registered):
                continue                 # never registered: it does not run
            if not interceptor and cls not in repo.contexts:
                continue
            body = "\n".join(code.split("\n")[info["start"] - 1:info["end"]])
            if not interceptor and not re.search(r"\boverride\s+[\w<>\s]*\bSaveChanges(?:Async)?\s*\(", body):
                continue
            em = re.findall(r"\bChangeTracker\s*\.\s*Entries\s*<\s*(?:[\w.]+\.)?(\w+)", body)
            if em and re.search(r"\.\s*\w*Events\b", body):
                dispatchers.add(repo.project_of(sf.path))
                bases.update(em)
    if not dispatchers:
        return
    methods = set()
    for b in bases:
        for (f, cls), info in C.classes.items():
            if cls != b or f not in idx.files or idx.files[f].lang != "c_sharp":
                continue
            body = "\n".join(idx.files[f].lines[info["start"] - 1:info["end"]])
            for mm in re.finditer(r"\b(?:protected|public|internal|private)\s+(?:virtual\s+)?void\s+(\w+)\s*\(\s*[\w.<>?]+\s+(\w+)\s*\)\s*(?:=>|\{)([^;{}]*;)?", body):
                tail = body[mm.end():mm.end() + 300]
                if re.search(r"\.\s*Add\s*\(\s*" + re.escape(mm.group(2)) + r"\s*\)", (mm.group(3) or "") + tail.split("}", 1)[0]):
                    methods.add(mm.group(1))
    in_repo = {c for (_f, c) in C.classes}
    if not methods or not all(b in in_repo for b in bases):
        methods |= set(DOMAIN_EVENT_REGISTRATION)
    # called inside the entity, or on an entity by application code (`item!.AddDomainEvent(new XEvent(item))`)
    call_rx = re.compile(r"(?<![\w.])(?:(?:this|base|[A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)*)\s*[!?]?\s*\.\s*)?(" + "|".join(sorted(methods)) + r")\s*\(\s*(?:new\s+([\w.]+)\s*\(|(\w+)\s*\))")
    for sf in repo.files:
        if not any(m in sf.text for m in methods) or (None not in dispatchers and not repo.runs_with(sf.path, dispatchers)):
            continue
        code = _strip_comments(sf.text)
        for m in call_rx.finditer(code):
            line = sf.line_of_offset(m.start())
            ev = m.group(2)
            if ev is None:               # a local: `var e = new XEvent(...); RegisterDomainEvent(e);`
                decl = re.findall(r"\b" + re.escape(m.group(3)) + r"\s*=\s*new\s+([\w.]+)\s*\(", code[max(0, m.start() - 1500):m.start()])
                ev = decl[-1] if decl else None
            if not ev:
                continue
            for hf, hcls in _mediator_targets(idx, repo, sf, ev, C.class_at(sf.path, line)):
                facts.add("call_edge", DET, _ev(sf, line), file=sf.path, line=line, target_file=hf, target_symbol=f"{hcls}.Handle")


def _route_prefix_convention(idx, repo, facts):
    """An MVC application-model convention that combines one prefix into every controller's route
    (`CombineAttributeRouteModel`), registered with `Conventions.Add(new X("api"))`. The prefix is
    the string literal passed to the constructor; a configuration value with a `?? "literal"`
    default counts as the literal."""
    convs = {}                           # convention class -> does it also prefix controllers without a route?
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
            # CombineAttributeRouteModel(prefix, null) is the prefix: a convention that combines every selector, or
            # assigns in the branch for selectors without a route model, prefixes controllers without [Route] too;
            # one guarded by `AttributeRouteModel != null` alone leaves them as they are
            guarded = re.search(r"AttributeRouteModel\s*(?:!=\s*null|is\s+not\s+null|is\s*\{)", body)
            unrouted = not guarded or bool(re.search(r"AttributeRouteModel\s*(?:==\s*null|is\s+null)\b", body)) \
                or bool(re.search(r"\belse\b[^;]*?\.\s*AttributeRouteModel\s*=(?!=)", body, re.S))
            convs[m.group(1)] = convs.get(m.group(1), False) or unrouted
    if not convs:
        return
    done = {}                            # project -> the first registration in it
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
            proj = repo.project_of(sf.path)
            if prefix is not None and prefix.strip("/") and proj not in done:
                done[proj] = (sf, m.start(), "/" + prefix.strip("/"), convs[m.group(1)])
    # one registration: the service's prefix; several (one per API project): each for its project and the projects it references
    for proj, (sf, at, prefix, unrouted) in done.items():
        dirs = [None] if len(done) == 1 or proj is None else sorted(repo.proj_closure.get(proj, {proj}), key=lambda d: (d != proj, d))
        for d in dirs:
            extra = dict(module_dir=d) if d is not None else {}
            facts.add("global_prefix", DET, _ev(sf, sf.line_of_offset(at)), file=sf.path, prefix=prefix, scope="mvc_controllers", unrouted=unrouted, **extra)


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


def _nav_filters(sf, facts, repo, scopes, not_ctx=None):
    """A navigation property used inside a LINQ lambda of a method that queries the owning entity
    (`articles.Where(x => x.Author.Username == name)`) joins the related table in that query. A set name on a
    receiver typed as something other than a DbContext (`cart.Orders`, an in-memory collection) is no query."""
    if not repo.nav:
        return
    for n in walk(sf.tree.root_node):
        if n.type not in ("method_declaration", "local_function_statement"):
            continue
        body = sf.node_text(n)
        if "=>" not in body:
            continue
        first = sf.line(n)
        ents = {repo.sets[m.group(2)] for m in re.finditer(r"(?:(?<![\w.])(\w+)\s*)?\.\s*(\w+)\b(?!\s*\()", body)
                if m.group(2) in repo.sets and not (m.group(1) and not_ctx and not_ctx(m.group(1), first + body[:m.start()].count("\n")))}
        ents |= {m.group(1) for m in re.finditer(r"\b(?:DbSet|IQueryable)<\s*(\w+)\s*>", body) if m.group(1) in repo.entities}
        ents |= {m.group(1) for m in re.finditer(r"\bSet<\s*(\w+)\s*>\s*\(", body) if m.group(1) in repo.entities}
        if not ents:
            continue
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


def _class_props(idx, sf, name):
    """{property: element type} of an in-repo class (`IReadOnlyCollection<TodoItemDto> Items` -> TodoItemDto)."""
    cf = idx.type_file(sf, name)
    info = idx.classes.classes.get((cf, name)) if cf else None
    if not info:
        return {}
    body = "\n".join(idx.files[cf].lines[info["start"] - 1:info["end"]])
    out = {}
    for pm in re.finditer(r"\bpublic\s+(?:virtual\s+|required\s+|init\s+)*([\w<>\[\]?., ]+?)\s+(\w+)\s*(?:\{\s*(?:get|init)|=>)", body):
        t = pm.group(1).replace("?", "").strip()
        g = re.match(r"[\w.]+<\s*([\w.]+)\s*>$", t)
        out[pm.group(2)] = (g.group(1) if g else t).split(".")[-1].rstrip("[]")
    return out


def _projections(idx, sf, facts, repo, scopes):
    """AutoMapper `ProjectTo<TDto>()` on a query over entity T builds the SELECT from TDto's members:
    a member named like a navigation of T (convention-based mapping, `Items` <- `Items`), or flattened
    from one (`AuthorName` <- `Author.Name`), or mapped from one in the CreateMap<T, TDto>
    configuration (`MapFrom(s => s.Author...)`), joins the related table; a nested DTO member recurses."""
    if not repo.nav or "ProjectTo" not in sf.text:
        return
    text = _strip_comments(sf.text)
    for m in re.finditer(r"\.\s*ProjectTo\s*<\s*([\w.]+)\s*>\s*\(", text):
        line = sf.line_of_offset(m.start())
        head = text[max(0, m.start() - 1500):m.start()]
        head = head[max(head.rfind(";"), head.rfind("{"), head.rfind("}")) + 1:] + "."

        def query_root(expr):
            for sm in re.finditer(r"\.\s*(\w+)\b(?!\s*\()|\bSet<\s*([\w.]+)\s*>|(?<![\w.])(_?\w+)\s*(?=\.)", expr):
                if sm.group(1) and sm.group(1) in repo.sets:
                    return repo.sets[sm.group(1)]
                if sm.group(2) and sm.group(2).split(".")[-1] in repo.entities:
                    return sm.group(2).split(".")[-1]
                if sm.group(3):
                    t = _scope_type(scopes, line, sm.group(3))
                    if t and t[0] in ("DbSet", "IQueryable", "IOrderedQueryable") and t[1] in repo.entities:
                        return t[1]
            return None
        root = query_root(head)
        if not root:
            # IMapper.ProjectTo<TDto>(source, ...): the query is the first argument, and running it reads its table
            src = re.split(r",(?![^()]*\))", _balanced(text, m.end() - 1))[0].strip()
            root = query_root(src + ".") if src else None
            if not root:
                continue
            facts.add("store_access", DET, _ev(sf, line), file=sf.path, technology=repo.tech, operation="read", logical_name=root, method="ProjectTo")
        todo, seen = [(root, m.group(1).split(".")[-1])], set()
        while todo:
            ent, dto = todo.pop()
            if (ent, dto) in seen or len(seen) > 20:
                continue
            seen.add((ent, dto))
            navs = repo.nav.get(ent, {})
            mapped, ignored = set(), set()
            for x in repo.files:              # explicit member maps: CreateMap<T, TDto>().ForMember(d => d.X, o => o.MapFrom(s => s.Nav...))
                for cm in re.finditer(r"\bCreateMap\s*<\s*(?:[\w.]+\.)?" + re.escape(ent) + r"\s*,\s*(?:[\w.]+\.)?" + re.escape(dto) + r"\s*>\s*\(", x.text):
                    stmt = _statement(x.text, cm.start())
                    mapped |= {fm.group(2) for fm in re.finditer(r"\bMapFrom\s*\(\s*(\w+)\s*=>\s*\1\s*\.\s*(\w+)", stmt)}
                    # ForMember(d => d.X, o => o.Ignore()): the member is not part of the projection
                    ignored |= {fm.group(2) for fm in re.finditer(r"\bForMember\s*\(\s*(\w+)\s*=>\s*\1\s*\.\s*(\w+)\s*,\s*(\w+)\s*=>\s*\3\s*\.\s*Ignore\s*\(", stmt)}
            hit = set(mapped & set(navs))
            own = _class_props(idx, sf, ent)
            for prop, et in _class_props(idx, sf, dto).items():
                if prop in ignored:
                    continue
                # an exact member of the entity wins over flattening (`ListId` <- ListId, not List.Id)
                # AutoMapper's aggregate flattening on a collection navigation: `LinesCount` <- Lines.Count(),
                # `LinesSumTotal` <- Lines.Sum(l => l.Total): a correlated subquery on the related table
                def flattens(n, rest):
                    if rest in _class_props(idx, sf, navs[n]):
                        return True
                    if (ent, n) not in repo.coll_nav:
                        return False
                    am = re.fullmatch(r"(Count|LongCount|Any)|(Sum|Min|Max|Average)(\w+)", rest)
                    return bool(am) and (am.group(1) is not None or am.group(3) in _class_props(idx, sf, navs[n]))
                nav = prop if prop in navs else None if prop in own else \
                    next((n for n in sorted(navs, key=len, reverse=True) if prop.startswith(n) and flattens(n, prop[len(n):])), None)
                if nav:
                    hit.add(nav)
                if nav == prop and et not in repo.entities and et != dto:
                    todo.append((navs[nav], et))
            for n in sorted(hit):
                facts.add("store_access", DET, _ev(sf, line), file=sf.path, technology=repo.tech, operation="read", logical_name=navs[n], method="ProjectTo")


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


def _split_top(args):
    """Top-level comma-separated arguments (brackets and string literals respected)."""
    out, depth, cur, q, i = [], 0, "", None, 0
    while i < len(args):
        ch = args[i]
        if q:
            cur += ch
            if ch == "\\" and q == '"' and i + 1 < len(args):
                cur += args[i + 1]; i += 1
            elif ch == q:
                q = None
        elif ch in "\"'":
            q = ch; cur += ch
        elif ch in "([{<":
            depth += 1; cur += ch
        elif ch in ")]}>":
            depth -= 1; cur += ch
        elif ch == "," and depth == 0:
            out.append(cur.strip()); cur = ""
        else:
            cur += ch
        i += 1
    if cur.strip():
        out.append(cur.strip())
    return out


def _cs_consts(repo):
    """{(class name, member): value} for `const string X = "..."` and `static readonly string X = "..."` members."""
    if getattr(repo, "_consts", None) is not None:
        return repo._consts
    out = {}
    C = repo.idx.classes
    for sf in repo.files:
        if "string" not in sf.text:
            continue
        code = _strip_comments(sf.text)
        for m in re.finditer(r"\b(?:const|static\s+readonly|readonly\s+static)\s+string\s+(\w+)\s*=\s*@?\"([^\"]*)\"\s*;", code):
            owner = C.class_at(sf.path, sf.line_of_offset(m.start()))
            if owner:
                out.setdefault((owner, m.group(1)), set()).add(m.group(2))
    repo._consts = out
    return out


def _cs_string(repo, expr, cls):
    """The value of a C# string expression built from literals, `const string` members (`Member` of the class `cls`
    or `Type.Member`), `nameof(X)` and interpolations of those; None when any part is computed at run time."""
    consts = _cs_consts(repo)

    def const(name):
        parts = name.split(".")
        vals = consts.get((parts[-2], parts[-1])) if len(parts) >= 2 else consts.get((cls, parts[-1]))
        return next(iter(vals)) if vals and len(vals) == 1 else None

    def one(e):
        e = e.strip()
        m = re.fullmatch(r'@?"([^"]*)"', e)
        if m:
            return m.group(1)
        m = re.fullmatch(r'nameof\s*\(\s*([\w.]+)\s*\)', e)
        if m:
            return m.group(1).split(".")[-1]
        m = re.fullmatch(r'(?:\$@|@\$|\$)"([^"]*)"', e)
        if m:
            bad = []

            def hole(h):
                v = one(h.group(1))
                if v is None:
                    bad.append(h.group(1))
                return v or ""
            s = re.sub(r"\{([^{}]+)\}", hole, m.group(1).replace("{{", "\0").replace("}}", "\1"))
            return None if bad else s.replace("\0", "{").replace("\1", "}")
        if re.fullmatch(r"[A-Za-z_][\w.]*", e):
            return const(e)
        return None
    parts = [p for p in re.split(r"\+(?=(?:[^\"]*\"[^\"]*\")*[^\"]*$)", expr)]
    vals = [one(p) for p in parts]
    return None if any(v is None for v in vals) else "".join(vals)


FE_BASE_RX = re.compile(r"^\s*(?:<[^<>{};]*>\s*)?:\s*(?:global::)?(?:FastEndpoints\s*\.\s*)?(?:Endpoint|EndpointWithoutRequest|EndpointWithMapping|EndpointWithMapper|Ep\s*\.\s*(?:Req|NoReq))\b")
FE_VERBS = {"Get": "GET", "Post": "POST", "Put": "PUT", "Patch": "PATCH", "Delete": "DELETE", "Head": "HEAD", "Options": "OPTIONS"}


def _fe_registrations(repo):
    """FastEndpoints hosts: [(project, route prefix or None when computed)] for every `UseFastEndpoints(...)` call;
    the prefix is `c.Endpoints.RoutePrefix = "api"` in the configuration lambda ("" when not set)."""
    if getattr(repo, "_fe_regs", None) is not None:
        return repo._fe_regs
    out = []
    for sf in repo.files:
        if "UseFastEndpoints" not in sf.text:
            continue
        code = _strip_comments(sf.text)
        for m in re.finditer(r"\.\s*UseFastEndpoints\s*\(", code):
            args = _balanced(code, m.end() - 1)
            pm = re.search(r"\bRoutePrefix\s*=\s*([^;,}\n]+)", args)
            prefix = "" if not pm else _cs_string(repo, pm.group(1), None)
            out.append((repo.project_of(sf.path), prefix, _fe_configurator(args)))
    repo._fe_regs = out
    return out


def _fe_configurator(args):
    """The global endpoint configurator of a UseFastEndpoints(...) configuration (`c.Endpoints.Configurator = ep => ...`),
    which FastEndpoints applies to every endpoint: "" when none is set, the lambda body when it is a lambda, None when
    it is a method group or variable whose effect is not read."""
    cm = re.search(r"\bConfigurator\s*=(?!=)\s*", args)
    if not cm:
        return ""
    lm = re.match(r"\(?\s*\w+\s*\)?\s*=>\s*", args[cm.end():])
    if not lm:
        return None
    rest = args[cm.end() + lm.end():]
    if rest.startswith("{"):
        return _balanced(rest, 0)
    return re.split(r"[;}]", rest, 1)[0]


def _fe_uses(repo, sf):
    """Is the FastEndpoints namespace in scope in this file (a using in it, a `global using` or an implicit
    `<Using Include="FastEndpoints" />` anywhere in the repository)?"""
    if re.search(r"^\s*using\s+FastEndpoints\s*;", sf.text, re.M):
        return True
    if getattr(repo, "_fe_global", None) is None:
        import os
        g = any(re.search(r"^\s*global\s+using\s+FastEndpoints\s*;", x.text, re.M) for x in repo.files)
        for p in getattr(repo.idx, "config_files", ()):
            if g:
                break
            if p.endswith(".csproj"):
                try:
                    with open(os.path.join(repo.idx.root, p), encoding="utf-8", errors="replace") as fh:
                        g = bool(re.search(r"<Using\s+Include\s*=\s*\"FastEndpoints\"", fh.read()))
                except OSError:
                    pass
        repo._fe_global = g
    return repo._fe_global


def _is_fe_endpoint(repo, info, depth=0):
    """Does the class derive (directly or through in-repo base classes) from a FastEndpoints endpoint base?"""
    if FE_BASE_RX.match(info.get("header", "")):
        return True
    if depth > 4:
        return False
    C = repo.idx.classes
    for b, _g in info["bases"]:
        for (f, c), binfo in C.classes.items():
            if c == b.split(".")[-1] and f in repo.idx.files and repo.idx.files[f].lang == "c_sharp" and _is_fe_endpoint(repo, binfo, depth + 1):
                return True
    return False


def _fe_group(repo, name):
    """A FastEndpoints `Group` subclass: (route prefix or None, its configuration text) from `Configure("prefix", ep => ...)`
    in its constructor."""
    C = repo.idx.classes
    for (f, c), info in C.classes.items():
        if c != name or f not in repo.idx.files or not any(b in ("Group", "SubGroup") for b, _g in info["bases"]):
            continue
        body = "\n".join(repo.idx.files[f].lines[info["start"] - 1:info["end"]])
        m = re.search(r"(?<![\w.])Configure\s*\(", body)
        if not m:
            return None, ""
        args = _split_top(_balanced(body, m.end() - 1))
        prefix = _cs_string(repo, args[0], c) if args else None
        parent = re.search(r"\bSubGroup\s*<\s*(\w+)\s*>", info.get("header", ""))
        if parent and prefix is not None:
            pp, ptext = _fe_group(repo, parent.group(1))
            return (None if pp is None else pp.strip("/") + "/" + prefix.strip("/")), ptext + "\n" + " ".join(args[1:])
        return prefix, " ".join(args[1:])
    return None, ""


def _fe_controls(cfg):
    """[(kind, name)] and the anonymous verbs ("*" = every verb) of a FastEndpoints Configure() body or group
    configuration: endpoints require an authenticated user unless AllowAnonymous() is called; Roles, Policies,
    Permissions, Claims and AccessControl are authorization, AuthSchemes names the authentication schemes."""
    ctl, anon = [], set()
    for m in re.finditer(r"(?<![\w.])(?:\w+\s*\.\s*)?(AllowAnonymous|Roles|Policies|Permissions|PermissionsAll|Claims|ClaimsAll|AccessControl|AuthSchemes)\s*\(", cfg):
        args = _balanced(cfg, m.end() - 1)
        if m.group(1) == "AllowAnonymous":
            verbs = re.findall(r"\bHttp\s*\.\s*(\w+)", args)
            anon |= {v.upper() for v in verbs} if verbs else {"*"}
        elif m.group(1) == "AuthSchemes":
            ctl.append(("authn", f"AuthSchemes({', '.join(re.findall(chr(34) + '([^' + chr(34) + ']*)' + chr(34), args)) or args.strip()[:40]})"))
        else:
            lits = re.findall(r"\"([^\"]*)\"", args)
            ctl.append(("authz", f"{m.group(1)}({', '.join(lits) or re.sub(chr(10), ' ', args.strip())[:40]})"))
    return list(dict.fromkeys(ctl)), anon


def _fastendpoints(idx, sf, facts, repo, cls, info, node):
    """A FastEndpoints endpoint class: the routes are declared in its Configure() override by the verb methods
    (`Get("/a", "/b")`, `Post(...)`, ...), by `Verbs(Http.GET, ...)` with `Routes(...)`, or by [HttpGet("/a")] on
    the class; the handler is its HandleAsync / ExecuteAsync override. `Group<T>()` adds the group's prefix and
    configuration, `UseFastEndpoints(c => c.Endpoints.RoutePrefix = "api")` the global prefix. Emitted only when a
    host that runs the class calls UseFastEndpoints()."""
    regs = [(p, pre, gc) for p, pre, gc in _fe_registrations(repo) if p is None or repo.runs_with(sf.path, {p})]
    if not regs or not _fe_uses(repo, sf) or re.search(r"\babstract\b", sf.node_text(node).split("{", 1)[0]):
        return False
    # the global Configurator runs for every endpoint: its AllowAnonymous / Roles / Policies apply to this one too;
    # when it branches (or is not a lambda) whether they apply is unknown, so every control is only conditional
    gconfs = [gc for _p, _pre, gc in regs]
    gcond = any(gc is None or re.search(r"\bif\s*\(|\?|\bswitch\b|\bis\b|&&|\|\||\bforeach\b", _strip_comments(gc)) for gc in gconfs)
    gtext_all = "\n".join(_strip_comments(gc) for gc in gconfs if gc)
    prefixes = {pre for _p, pre, _gc in regs}
    if None in prefixes or len(prefixes) != 1:
        return True                      # a computed or ambiguous global prefix: the paths are unknown
    gprefix = prefixes.pop()
    body = node.child_by_field_name("body")
    cfg, handler, hline = None, None, None
    for mnode in (body.children if body is not None else ()):
        if mnode.type != "method_declaration":
            continue
        nm = mnode.child_by_field_name("name")
        name = sf.node_text(nm) if nm is not None else ""
        if name == "Configure" and cfg is None:
            b = mnode.child_by_field_name("body")
            cfg = sf.node_text(b) if b is not None else sf.node_text(mnode)
            cline = sf.line(mnode)
        elif name in ("HandleAsync", "ExecuteAsync") and (handler is None or name == "HandleAsync" and handler != "HandleAsync"):
            handler, hline = name, sf.line(mnode)
    attrs = _attributes(sf, node)
    routes = []                          # (verb, route expression)
    if cfg is not None:
        code = _strip_comments(cfg)
        for m in re.finditer(r"(?<![\w.])(Get|Post|Put|Patch|Delete|Head|Options)\s*\(", code):
            for a in _split_top(_balanced(code, m.end() - 1)):
                routes.append((FE_VERBS[m.group(1)], a))
        vm = re.search(r"(?<![\w.])Verbs\s*\(", code)
        rm = re.search(r"(?<![\w.])Routes\s*\(", code)
        if vm and rm:
            verbs = [v.upper() for v in re.findall(r"\bHttp\s*\.\s*(\w+)", _balanced(code, vm.end() - 1))]
            for a in _split_top(_balanced(code, rm.end() - 1)):
                routes += [(v, a) for v in verbs]
        start_line = cline
    else:
        code, start_line = "", info["start"]
    for n, a in attrs:
        if n.startswith("Http") and n[4:] in HTTP_VERBS and a:
            routes.append((n[4:].upper(), _split_top(a)[0]))
    if not routes:
        return True
    gm = re.search(r"(?<![\w.])Group\s*<\s*([\w.]+)\s*>\s*\(", code)
    gtext, gprefix2 = "", ""
    if gm:
        gp, gtext = _fe_group(repo, gm.group(1).split(".")[-1])
        if gp is None:
            return True                  # the group's prefix is unknown
        gprefix2 = gp
    ctl_pairs, anon = _fe_controls(gtext)
    own_ctl, own_anon = _fe_controls(code)
    glob_ctl, glob_anon = _fe_controls(gtext_all)
    ctl_pairs = list(dict.fromkeys(ctl_pairs + own_ctl + glob_ctl))
    anon |= own_anon
    if not gcond:
        anon |= glob_anon
    anon |= {"*"} if "AllowAnonymous" in {n for n, _ in attrs} else set()
    attr_ctl = _authorize_controls(attrs)
    ctl_pairs = list(dict.fromkeys(ctl_pairs + attr_ctl))
    facts.add("router", DET, _ev(sf, info["start"]), file=sf.path, local=cls, own_prefix="", root=True)
    for verb, expr in routes:
        route = _cs_string(repo, expr, cls)
        if route is None:
            continue
        route = re.sub(r"\{(\w+)(?::[^{}]*)?\??\}", r"{\1}", route)
        path = "/" + "/".join(p.strip("/") for p in (gprefix, gprefix2, route) if p.strip("/"))
        is_anon = "*" in anon or verb in anon
        if is_anon:
            ctl = []                     # AllowAnonymous metadata on the verb bypasses authentication and every policy
        else:
            cflag = dict(conditional=True) if gcond else {}
            ctl = [facts.add("control", DET, _ev(sf, start_line), file=sf.path, control_kind=k, name=n, scope="route", **cflag) for k, n in ctl_pairs]
            if not any(k == "authn" for k, _n in ctl_pairs):
                # FastEndpoints secures every endpoint unless AllowAnonymous() is called
                ctl.insert(0, facts.add("control", DET, _ev(sf, start_line), file=sf.path, control_kind="authn", name="FastEndpoints default authorization", scope="route", **cflag))
        extra = dict(handler_file=sf.path, handler_symbol=f"{cls}.{handler}", handler_line=hline) if handler else dict(handler_file=sf.path, handler_scope="class", handler_class=cls)
        facts.add("entry_point", DET, _ev(sf, start_line), file=sf.path, protocol="http", method=verb, path=path, router=cls, route_controls=ctl,
                  anonymous=is_anon, **extra)
    return True


SMTP_NAMESPACES = {"System.Net.Mail": "System.Net.Mail", "MailKit.Net.Smtp": "MailKit"}


def _smtp_client(repo, sf, lines, i, recv, ftype, spans):
    """The package of the SmtpClient (System.Net.Mail or MailKit.Net.Smtp) that `recv` holds at line i, or None:
    a field, parameter or local declared with that type or assigned `new SmtpClient()`, the type written fully
    qualified or brought in by a using (or a `global using` anywhere in the repository)."""
    lo = max([s0 for s0, e0 in spans if s0 <= i <= e0] or [max(1, i - 30)])
    window = "\n".join(lines[max(0, lo - 1):i])
    decl = re.findall(r"\bnew\s+((?:[\w.]+\.)?SmtpClient)\s*\(", "".join(re.findall(r"\b" + re.escape(recv) + r"\s*=\s*new\s+[\w.]+\s*\(", window)))
    decl += re.findall(r"\b((?:[\w.]+\.)?SmtpClient)\s+" + re.escape(recv) + r"\s*[=;,)]", window)
    if not decl and ftype and ftype[0] == "SmtpClient":
        decl = ["SmtpClient"]
    if not decl:
        return None
    t = decl[-1]
    if "." in t:
        return SMTP_NAMESPACES.get(t.rsplit(".", 1)[0])
    used = set(re.findall(r"^\s*using\s+([\w.]+)\s*;", sf.text, re.M))
    if getattr(repo, "_global_usings", None) is None:
        repo._global_usings = {g for x in repo.files for g in re.findall(r"^\s*global\s+using\s+([\w.]+)\s*;", x.text, re.M)}
    hits = [SMTP_NAMESPACES[n] for n in SMTP_NAMESPACES if n in used or n in repo._global_usings]
    return hits[0] if len(set(hits)) == 1 else ("MailKit" if hits else None)


SINGLE_READ_RX = re.compile(r"(?:GetById|GetBy\w+|Find|FirstOrDefault|First|SingleOrDefault|Single|LastOrDefault|Last)(?:Async)?$")


def _entity_locals(idx, sf, facts, repo, l, i, typed, spans, ent_locals):
    """A local read as one entity -- `var c = await _repository.GetByIdAsync(id)` on an IRepository<T>,
    `var o = await ctx.Orders.FindAsync(id)`, or `var item = order.Items.FirstOrDefault(...)` on a collection
    navigation of such a local -- holds a T: a call of a method T declares (`c.UpdateName(...)`) is a call edge
    into the entity's method."""
    lo = max([s0 for s0, e0 in spans if s0 <= i <= e0] or [0])
    m = re.search(r"\b(?:var|[A-Z]\w*\??)\s+(\w+)\s*=\s*(?:await\s+)?(_?\w+)\s*!?\s*\.\s*(\w+)(?:\s*\.\s*(\w+))?\s*(?:<[^<>]*>)?\s*\(", l)
    if m:
        var, recv, a, b = m.groups()
        ent = None
        if (lo, recv) in ent_locals:
            src = ent_locals[(lo, recv)]
            t = repo.nav.get(src, {}).get(a)
            if t and b and (src, a) in repo.coll_nav and SINGLE_READ_RX.match(b):
                ent = t
        else:
            ft = typed(recv)
            if ft and b is None and ft[0] in REPO_TYPES and ft[0] not in ("IQueryable", "IMongoCollection") and ft[1] and SINGLE_READ_RX.match(a):
                ent = ft[1]
            elif ft and b and a in repo.sets and (ft[0] in repo.contexts or ft[0].endswith("Context")) and SINGLE_READ_RX.match(b):
                ent = repo.sets[a]
        if ent:
            ent_locals[(lo, var)] = ent
        else:
            ent_locals.pop((lo, var), None)
    else:                                # a new entity: `var item = new TodoItem { ... }` / `new TodoItem(...)`
        nm = re.search(r"\b(?:var|[A-Z]\w*\??)\s+(\w+)\s*=\s*new\s+(?:[\w.]+\.)?(\w+)\s*[({]", l)
        if nm:
            if nm.group(2) in set(repo.sets.values()):
                ent_locals[(lo, nm.group(1))] = nm.group(2)
            else:
                ent_locals.pop((lo, nm.group(1)), None)
    for cm in re.finditer(r"(?<![\w.])(\w+)\s*!?\s*\.\s*(\w+)\s*\(", l):
        ent = ent_locals.get((lo, cm.group(1)))
        if not ent:
            continue
        tf = idx.type_file(sf, ent)
        info = idx.classes.classes.get((tf, ent)) if tf else None
        if not info:
            continue
        body = "\n".join(idx.files[tf].lines[info["start"] - 1:info["end"]])
        if re.search(r"\b(?:public|internal)\s+(?:virtual\s+|async\s+|override\s+)*[\w<>\[\]?,. ]+?\s+" + re.escape(cm.group(2)) + r"\s*\(", body):
            facts.add("call_edge", DET, _ev(sf, i), file=sf.path, line=i, target_file=tf, target_symbol=f"{ent}.{cm.group(2)}")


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
        # only a fallback policy guards every endpoint; RequireAuthenticatedUser() inside a named policy
        # (AddPolicy("Admin", p => p.RequireAuthenticatedUser())) guards only the endpoints that name it
        ccode = _strip_comments(text)
        fb = next((m for m in re.finditer(r"\bFallbackPolicy\s*=(?![=>])(?!\s*(?:null|default)\b)|\bSetFallbackPolicy\s*\((?!\s*(?:null|default)\b)", ccode)), None)
        if fb:
            facts.add("control", DET, _ev(sf, sf.line_of_offset(fb.start())), file=sf.path, control_kind="authn", name="authorization fallback policy", scope="service")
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
        if _is_fe_endpoint(repo, info) and _fastendpoints(idx, sf, facts, repo, cls, info, node):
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
            facts.add("router", DET, _ev(sf, start), file=sf.path, local=cls, own_prefix=own.lstrip("~").replace("/[action]", "").replace("[action]", ""), root=True, mvc_controller=mvc,
                      class_route=bool(rm))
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
    spans = []

    def method_spans():
        """(start, end) lines of the file's methods, constructors and local functions."""
        if not spans:
            spans.extend((sf.line(n), sf.end_line(n)) for n in walk(sf.tree.root_node)
                         if n.type in ("method_declaration", "constructor_declaration", "local_function_statement", "accessor_declaration"))
            spans.append((0, 0))
        return spans
    raw_sql = next((t for u, t in (("Npgsql", "postgres"), ("Google.Cloud.Spanner.Data", "sql"), ("Microsoft.Data.SqlClient", "mssql"), ("System.Data.SqlClient", "mssql"),
                                  ("MySqlConnector", "mysql"), ("MySql.Data", "mysql"), ("Microsoft.Data.Sqlite", "sqlite"), ("Dapper", repo.tech))
                    if re.search(r"^\s*using\s+" + re.escape(u) + r"\b", sf.text, re.M)), None)
    sql_consts = dict(re.findall(r"\bstring\s+(\w+)\s*=\s*\"(\w+)\"", sf.text)) if raw_sql else {}
    _includes(sf, facts, repo, scopes)
    def not_ctx(recv, ln):
        """Is `recv` typed (parameter, local or field) as something other than an EF Core context?"""
        if recv == "this":
            return False
        owner = C.class_at(sf.path, ln)
        ft = _scope_type(scopes, ln, recv) or (C.field_type(sf.path, owner, recv) if owner else None)
        return bool(ft) and not (ft[0] in repo.contexts or ft[0].endswith("Context"))
    _nav_filters(sf, facts, repo, scopes, not_ctx)
    _projections(idx, sf, facts, repo, scopes)
    ent_locals = {}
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
        mi = re.search(r"\.\s*MapIdentityApi\s*<\s*[\w.]+\s*>\s*\(", code_lines[i - 1]) if i <= len(code_lines) else None
        hm = None
        if mi:
            # the receiver chain: `app.MapIdentityApi<U>()`, `group.MapIdentityApi<U>()` or
            # `app.MapGroup("/account").RequireAuthorization().MapIdentityApi<U>()` (on one line or several)
            pos = offsets[i - 1] + mi.start()
            head = code[max(code.rfind(";", 0, pos), code.rfind("{", 0, pos), code.rfind("}", 0, pos)) + 1:pos]
            hm = re.fullmatch(r"\s*(?:return\s+)?(\w+)\s*((?:\.\s*\w+\s*(?:<[^<>]*>)?\s*\((?:[^()]|\([^()]*\))*\)\s*)*)", head)
        if hm and not re.search(r"\.\s*MapGroup\s*\(\s*(?!\"[^\"]*\"\s*\))", hm.group(2)):   # a computed group prefix: the paths are unknown
            m = hm
            recv, chain = hm.group(1), hm.group(2)
            if recv not in groups and f"minimal:{recv}" not in groups:
                groups.add(f"minimal:{recv}")
                facts.add("router", DET, _ev(sf, i), file=sf.path, local=recv, own_prefix="", root=True)
            prefixes = re.findall(r"\.\s*MapGroup\s*\(\s*\"([^\"]*)\"\s*\)", chain)
            chain_authed = bool(_require_authorization(chain))
            chain_anon = bool(re.search(r"\.\s*AllowAnonymous\s*\(", chain))
            if prefixes or chain_authed or chain_anon:
                # an inline group: a router of its own under the receiver, carrying the group's controls
                g = f"{recv}:identity:{i}"
                facts.add("router", DET, _ev(sf, i), file=sf.path, local=g, own_prefix="", root=False)
                facts.add("router_mount", DET, _ev(sf, i), file=sf.path, parent=recv, prefix="/" + "/".join(p.strip("/") for p in prefixes if p.strip("/")),
                          child_file=sf.path, child_local=g)
                for kind, name in _require_authorization(chain):
                    facts.add("control", DET, _ev(sf, i), file=sf.path, control_kind=kind, name=name, scope="router", router=g, ordered=False)
                parent[g] = recv
                if chain_authed:
                    group_auth.add(g)
                if chain_anon:
                    anon_groups.add(g)
                recv = g
            tail_ctl = _require_authorization(_statement(code, pos)[len(mi.group(0)):])
            # each route is library code: what it touches follows IdentityApiEndpointRouteBuilderExtensions
            # (login and refresh build the claims principal from the user, claims and roles; login and
            # manage/2fa read and write the authenticator key and recovery codes in the user tokens)
            tbl = repo.id_tbl or {"users": "AspNetUsers"}
            principal = [("claims", "read"), ("userroles", "read"), ("roles", "read"), ("roleclaims", "read")]
            for verb, path, authed, touches in (("POST", "/register", 0, [("users", "write")]), ("POST", "/login", 0, [("users", "write")] + principal + [("tokens", "write")]),
                                                ("POST", "/refresh", 0, [("users", "read")] + principal), ("GET", "/confirmEmail", 0, [("users", "write")]),
                                                ("POST", "/resendConfirmationEmail", 0, [("users", "read")]), ("POST", "/forgotPassword", 0, [("users", "read")]),
                                                ("POST", "/resetPassword", 0, [("users", "write")]), ("POST", "/manage/2fa", 1, [("users", "write"), ("tokens", "write")]),
                                                ("GET", "/manage/info", 1, [("users", "read")]), ("POST", "/manage/info", 1, [("users", "write")])):
                ctl = [facts.add("control", DET, _ev(sf, i), file=sf.path, control_kind="authn", name="MapIdentityApi.RequireAuthorization", scope="route")] if authed else []
                ctl += [facts.add("control", DET, _ev(sf, i), file=sf.path, control_kind=k, name=n, scope="route") for k, n in tail_ctl]
                # the library's own endpoints carry no [AllowAnonymous]: a group's RequireAuthorization still guards them
                anon, g2 = None, recv
                for _ in range(10):          # the nearest group that decides
                    if g2 in anon_groups or g2 in group_auth:
                        anon = g2 in anon_groups
                        break
                    if g2 not in parent:
                        break
                    g2 = parent[g2]
                anon = (not authed) if anon is None else anon
                eid = facts.add("entry_point", DET, _ev(sf, i), file=sf.path, protocol="http", method=verb, path=path, router=recv, route_controls=ctl,
                                anonymous=anon, handler_scope="provided", provided_by="Microsoft.AspNetCore.Identity", infrastructure=False)
                for role, op in touches:
                    if role in tbl:
                        facts.add("store_access", DET, _ev(sf, i), file=sf.path, technology=repo.tech, operation=op, logical_name=tbl[role], method="MapIdentityApi",
                                  package="Microsoft.AspNetCore.Identity", entry_fact=eid)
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
                if ftype in ("IQueryable", "IOrderedQueryable", "DbSet"):
                    if generic not in repo.entities and ftype != "DbSet":
                        continue         # a query of a projection (IQueryable<string>, IQueryable<OrderDto>) names no table
                    for hf, hcls, et in repo.ext.get(meth, ()):       # a query extension: query.WithLines()
                        if et == generic or et not in repo.entities:
                            facts.add("call_edge", DET, _ev(sf, i), file=sf.path, line=i, target_file=hf, target_symbol=f"{hcls}.{meth}")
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
                for table, op in _identity_access(repo, ftype, meth):
                    facts.add("store_access", DET, _ev(sf, i), file=sf.path, technology=repo.tech, logical_name=table, method=meth, package="Microsoft.AspNetCore.Identity", operation=op)
            elif ftype in MEDIATOR_TYPES and meth in ("Send", "Publish", "CreateStream"):
                rest = l[cm.end():]
                if not rest.strip() and i < len(lines):
                    rest = lines[i]          # the argument starts on the next line
                arg = re.match(r"\s*new\s+([\w.]+)|\s*(\w+)\s*[,)]", rest)
                req = arg.group(1) if arg and arg.group(1) else None
                if arg and arg.group(2):        # var q = new X(...); _mediator.Send(q), within the enclosing method
                    lo = max([s0 for s0, e0 in method_spans() if s0 <= i <= e0] or [i - 20])
                    decl = [d.group(1) for d in re.finditer(r"\b" + re.escape(arg.group(2)) + r"\s*=\s*new\s+([\w.]+)", "\n".join(lines[max(0, lo - 1):i]))]
                    req = decl[-1] if decl else (_scope_type(scopes, i, arg.group(2)) or (None,))[0]
                if arg and arg.group(2) and "." not in (req or "."):
                    # the parameter's declared type with its qualifier: `Create.Command command`
                    pm = re.findall(r"\b([A-Z]\w*(?:\.\w+)+)\s+" + re.escape(arg.group(2)) + r"\s*[,)]", "\n".join(lines[max(0, i - 30):i]))
                    if pm and pm[-1].split(".")[-1] == req:
                        req = pm[-1]
                targets = _mediator_targets(idx, repo, sf, req, cls)
                for hf, hcls in targets:
                    facts.add("call_edge", DET, _ev(sf, i), file=sf.path, line=i, target_file=hf, target_symbol=f"{hcls}.Handle")
                if meth != "Publish":         # Send and CreateStream run the request pipeline around the handler
                    short = (req or "").split(".")[-1]
                    for pf, pcls, pmeth, preq, stream, cons, projs in repo.pipeline:
                        if stream != (meth == "CreateStream"):
                            continue
                        if (preq is None and _pipeline_applies(repo, sf, short, cons, projs)) or \
                                (preq == short and short and _pipeline_applies(repo, sf, short, (), projs)):
                            facts.add("call_edge", DET, _ev(sf, i), file=sf.path, line=i, target_file=pf, target_symbol=f"{pcls}.{pmeth}")
        _entity_locals(idx, sf, facts, repo, l, i, typed, method_spans(), ent_locals)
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
        if not cont and i >= 2 and re.match(r"\s*\.\s*\w+\s*(?:<[^>]*>)?\s*\(", l):
            # a fluent chain broken after the set (`_context.Orders` / `.Include(...)`), or with the receiver and
            # the set on lines of their own (`_context` / `.Orders` / `.FindAsync(...)`), comments and blank lines
            # between: the statement's head joined to this line; only the call on this line counts here
            head, k = [], i - 1
            while k >= 1 and len(head) < 8:
                prev = code_lines[k - 1].strip() if k <= len(code_lines) else ""
                k -= 1
                if not prev:
                    continue
                if prev.endswith((";", "{", "}", ")")):
                    break
                head.insert(0, prev)
                if not prev.startswith("."):
                    break
            if head and not head[0].startswith("."):
                tail = re.search(r"(?<![\w.])(_?\w+)\s*\.\s*(\w+)\s*$", "".join(head))
                if tail and tail.group(2) in repo.sets:
                    chain = tail.group(1) + "." + tail.group(2) + l.strip()
        for cm in re.finditer(r"(?<![\w.])(_?\w+)\s*\.\s*(\w+)\s*\.\s*(\w+)\s*(?:<[^>]*>)?\s*\(", chain):
            ft = typed(cm.group(1))
            ent = repo.sets.get(cm.group(2))
            if ft and ent and (ft[0] in repo.contexts or ft[0].endswith("Context")):
                # a query extension on this set's entity anywhere in the chain: context.Orders.Where(...).WithDetails()
                for name in dict.fromkeys([cm.group(3)] + re.findall(r"\.\s*(\w+)\s*(?:<[^<>]*>)?\s*\(", chain[cm.end():])):
                    for hf, hcls, et in repo.ext.get(name, ()):
                        if et != ent and et in repo.entities:
                            continue
                        facts.add("call_edge", DET, _ev(sf, i), file=sf.path, line=i, target_file=hf, target_symbol=f"{hcls}.{name}")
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
        for cm in re.finditer(r"(?<![\w.])(_?\w+)\s*\.\s*(Send|SendAsync|SendMailAsync|Connect|ConnectAsync)\s*\(", l):
            pkg = _smtp_client(repo, sf, lines, i, cm.group(1), typed(cm.group(1)), method_spans())
            if pkg:                               # a mail client's call site: the route reaches the relay here
                facts.add("outbound_call", DET, _ev(sf, i), file=sf.path, protocol="smtp", operation=cm.group(2), sdk_service="SMTP mail relay", host=None, entity_kind="system", package=pkg)

