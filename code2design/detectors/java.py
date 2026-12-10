"""Java detector: Spring MVC/WebFlux controllers (class-level and method mappings, multi-path and
bare mappings, mappings declared on an interface and served by its implementation), WebFlux/WebMvc.fn
functional routes (route()/andRoute()/RouterFunctions.route().GET()), JAX-RS resources (@Path,
@GET.., @ApplicationPath), @ModelAttribute pre-handlers as call edges, method security annotations
(argument-aware: permitAll()/true/anonymous enforce nothing, and a method-level one replaces the
class-level one of its family) and the Spring Security filter chain as controls, Feign and
@HttpExchange client interfaces as outbound calls, Spring Data repositories resolved to entity tables
(@Query/@Modifying decide read or write), MyBatis mappers (annotation SQL and XML mapper files),
JdbcTemplate and EntityManager access, JPA entities as schemas, grpc-java, message listeners,
outbound HTTP, secrets and weaknesses, and datasource engines from application properties.
Coverage statement: annotation literals only; functional-route nest()/path() prefixes are not
applied (an unresolved fact says so)."""
import os, re
from ..model import classify_control, is_secret_name, evidence, text_evidence
from ..index import IGNORE_DIRS
from .common import sql_operation, sql_table, host_of_url, is_local, grpc_service_name, looks_like_secret_literal

DET = "java@0.5"
REPO_BASES = ("JpaRepository", "CrudRepository", "PagingAndSortingRepository", "Repository", "MongoRepository", "ReactiveCrudRepository", "ReactiveMongoRepository", "ListCrudRepository",
              "R2dbcRepository", "ElasticsearchRepository", "CassandraRepository", "JpaSpecificationExecutor", "KeyValueRepository")
MAPPING_RX = re.compile(r"@(Get|Post|Put|Patch|Delete|Request)Mapping\b(\s*\((?:[^()]|\([^()]*\))*\))?")
STORE_IMPORTS = [("org.springframework.data.redis", "redis"), ("redis.clients.jedis", "redis"), ("io.lettuce", "redis"), ("org.springframework.data.mongodb", "mongodb"), ("com.mongodb", "mongodb"),
                 ("org.springframework.kafka", "kafka"), ("org.apache.kafka", "kafka"), ("org.springframework.amqp", "rabbitmq"), ("com.rabbitmq", "rabbitmq"), ("com.amazonaws.services.s3", "s3"),
                 ("software.amazon.awssdk.services.s3", "s3"), ("software.amazon.awssdk.services.dynamodb", "dynamodb"), ("org.elasticsearch", "elasticsearch")]
SDK_IMPORTS = [("com.stripe", ("Stripe API", "api.stripe.com", "system")), ("com.twilio", ("Twilio API", "api.twilio.com", "system")), ("com.sendgrid", ("SendGrid API", "api.sendgrid.com", "system")),
               ("io.opentelemetry.exporter", ("OTLP collector", None, "system")), ("com.google.cloud.vertexai", ("Google Vertex AI", None, "llm_api")), ("com.theokanning.openai", ("OpenAI API", "api.openai.com", "llm_api")),
               ("dev.langchain4j", ("LLM API via langchain4j", None, "llm_api")), ("org.springframework.mail", ("SMTP mail relay", None, "system")), ("jakarta.mail", ("SMTP mail relay", None, "system"))]
JDBC_TECH = [("postgresql", "postgres"), ("mysql", "mysql"), ("mariadb", "mysql"), ("sqlserver", "mssql"), ("sqlite", "sqlite"), ("oracle", "sql"), ("h2", "sql"), ("hsqldb", "sql"), ("mongodb", "mongodb")]


SEC_RULE_RX = (r"\.(?:requestMatchers|antMatchers|mvcMatchers|pathMatchers|regexMatchers)\(((?:[^()]|\((?:[^()]|\([^()]*\))*\))*)\)\s*\.(permitAll|authenticated|fullyAuthenticated|hasRole|hasAnyRole|hasAuthority|hasAnyAuthority|access|denyAll|anonymous)\b"
               r"|\.(?:anyRequest|anyExchange)\(\)\s*\.(\w+)")


# method-security and related annotations; group 2 is the argument text (string literals are kept whole,
# so parentheses inside a SpEL expression do not end the match)
SEC_ANN_RX = re.compile(r"@(PreAuthorize|Secured|RolesAllowed|PermitAll|DenyAll|CrossOrigin|RateLimiter)\b(?:\s*\(((?:\"(?:[^\"\\]|\\.)*\"|[^()\"])*)\))?")
# a method-level annotation replaces the class-level one of the same family (Spring method security)
SEC_FAMILY = {"PreAuthorize": "prepost", "Secured": "secured", "RolesAllowed": "jsr250", "PermitAll": "jsr250", "DenyAll": "jsr250"}
JAXRS_PATH_RX = re.compile(r"@Path\(\s*(?:value\s*=\s*)?\"([^\"]*)\"")
JAXRS_VERB_RX = re.compile(r"@(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\b(?!\s*\()")
CLIENT_ANN_RX = re.compile(r"@(FeignClient|HttpExchange)\b\s*(?:\(((?:[^()]|\([^()]*\))*)\))?")
MYBATIS_SQL_RX = re.compile(r"@(Select|Insert|Update|Delete)\s*\(\s*(?:value\s*=\s*)?\{?\s*((?:\"(?:[^\"\\]|\\.)*\"\s*\+?\s*,?\s*)+)")


_ANN_NAME_RX = re.compile(r"@[\w.]+")


def _strip_annotations(line):
    """Remove every `@Name` and `@Name(...)` from a line, skipping a balanced argument list (strings and nested calls of
    any depth included). An argument list that does not close on the line is dropped up to the end of the line."""
    out, i, n = [], 0, len(line)
    while i < n:
        m = _ANN_NAME_RX.match(line, i) if line[i] == "@" else None
        if not m:
            out.append(line[i]); i += 1; continue
        i = m.end()
        k = i
        while k < n and line[k] in " \t":
            k += 1
        if k < n and line[k] == "(":
            depth, q = 0, None
            while k < n:
                ch = line[k]
                if q:
                    if ch == "\\":
                        k += 1
                    elif ch == q:
                        q = None
                elif ch in "\"'":
                    q = ch
                elif ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    if depth == 0:
                        k += 1; break
                k += 1
            i = k
    return "".join(out)


def _call_args(text):
    """The argument text of a call whose `(` starts `text` (balanced parentheses, string literals skipped)."""
    depth, q = 0, None
    for k, ch in enumerate(text):
        if q:
            q = None if ch == q and text[k - 1] != "\\" else q
        elif ch in "\"'":
            q = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[1:k]
    return text[1:]


def _ev(sf, s, e=None, symbol=None):
    return evidence(sf, s, e, DET, symbol)


def _open_annotation(name, args):
    """True when a method-security annotation lets every caller through: @PermitAll,
    @PreAuthorize("permitAll()") / ("true"), @Secured("IS_AUTHENTICATED_ANONYMOUSLY")."""
    if name == "PermitAll":
        return True
    vals = re.findall(r"\"((?:[^\"\\]|\\.)*)\"", args or "")
    if name == "PreAuthorize":
        return len(vals) == 1 and bool(re.fullmatch(r"\s*(permitAll(\(\))?|true)\s*", vals[0]))
    if name == "Secured":
        return any(v.strip() in ("IS_AUTHENTICATED_ANONYMOUSLY", "ROLE_ANONYMOUS") for v in vals)
    return False


def _security(text, skip=("RateLimiter",), families=None):
    """-> ([(kind, name, family)], {families opened}) for the security annotations in `text`. `families`: the
    method-security families Spring enforces (None: not known, all kept)."""
    ctl, opened = [], set()
    for a in SEC_ANN_RX.finditer(text):
        name = a.group(1)
        if name in skip or (families is not None and SEC_FAMILY.get(name) and SEC_FAMILY[name] not in families):
            continue
        if _open_annotation(name, a.group(2)):
            opened.add(SEC_FAMILY[name])
            continue
        kind = "authz" if name == "DenyAll" else classify_control(name)
        if kind:
            ctl.append((kind, "@" + name, SEC_FAMILY.get(name)))
    return ctl, opened


def _decl_line(lines, info, cls):
    """Line of `class|interface|record|enum Name` inside a class node (which starts at its annotations)."""
    rx = re.compile(r"\b(?:class|interface|record|enum)\s+" + re.escape(cls) + r"\b")
    return next((j for j in range(info["start"], min(info["end"], info["start"] + 40) + 1) if rx.search(lines[j - 1])), info["start"])


def _annotated_methods(lines, start, end):
    """[(method name, annotation text, line of the annotation block, signature line)] in lines start..end."""
    out, block, top, depth = [], [], None, 0
    for j in range(start, end + 1):
        st = lines[j - 1].strip()
        if depth > 0 or st.startswith("@"):
            if not block:
                top = j
            block.append(st)
            depth = max(0, depth + st.count("(") - st.count(")"))
            if depth == 0 and not re.fullmatch(r"(@[\w.]+(\s*\(.*\))?\s*)+", st) and re.search(r"\b(\w+)\s*\(", re.sub(r"@[\w.]+(\s*\([^()]*\))?", "", st)):
                m = re.search(r"\b(\w+)\s*\(", re.sub(r"@[\w.]+(\s*\([^()]*\))?", "", st))
                out.append((m.group(1), "\n".join(block), top, j)); block = []
            continue
        if not st or st.startswith(("//", "*", "/*")):
            continue
        if block:
            m = re.search(r"\b(\w+)\s*\(", st)
            if m and not re.match(r"(?:class|interface|record|enum)\b", st) and " class " not in f" {st} ":
                out.append((m.group(1), "\n".join(block), top, j))
            block = []
    return out


def _paths(args):
    """Path literals of a mapping annotation's arguments: "/a", {"/a", "/b"}, value = "/a", path = {...}."""
    if not args:
        return [""]
    a = args.strip()[1:-1]
    m = re.search(r"(?:^|,)\s*(?:value|path)\s*=\s*(\{[^}]*\}|\"[^\"]*\")", a) or re.match(r"\s*(\{[^}]*\}|\"[^\"]*\")", a)
    if not m:
        return [""]
    return re.findall(r"\"([^\"]*)\"", m.group(1)) or [""]


class _Repo:
    def __init__(self, idx):
        self.idx = idx
        self.files = [sf for sf in idx.files.values() if sf.lang == "java" and not sf.is_test]
        C = idx.classes
        self.entities = {}     # entity class -> (table, file, line, end, tech kind)
        self.repos = {}        # repository type -> entity class
        self.repo_ops = {}     # (repository type, method) -> read | write from @Modifying / @Query
        self.lazy = {}         # entity class -> {field: [related entity, "table:join"]} for LAZY JPA relations
        self.relations = {}    # entity class -> [(related entity or join table, eager, cascade)] from JPA mappings
        self.mapper_joins = {} # MyBatis mapper interface -> {method: [joined tables]}
        self.mappers = {}      # MyBatis mapper interface -> {method: (operation, table)}
        self.class_ann = {}    # (file, cls) -> annotation text before the declaration
        self.ifaces = set()    # (file, cls) declared as interfaces
        self.variants = set()  # routers already emitted for handlers that lift a class-level control
        self.mapper_fqn = {}   # fully qualified mapper interface name -> simple name
        mapper_pkgs = sorted({m.group(1) for sf in self.files for m in re.finditer(r"@MapperScan\(\s*(?:basePackages\s*=\s*|value\s*=\s*)?\{?\s*\"([\w.]+)\"", sf.text)})
        for (f, cls), info in sorted(C.classes.items()):
            sf = idx.files.get(f)
            if sf is None or sf.lang != "java" or sf.is_test:
                continue
            decl = _decl_line(sf.lines, info, cls)
            self.class_ann[(f, cls)] = "\n".join(sf.lines[info["start"] - 1:decl - 1])
            if re.search(r"\binterface\s+" + re.escape(cls) + r"\b", sf.lines[decl - 1]):
                self.ifaces.add((f, cls))
        for (f, cls), info in sorted(C.classes.items()):
            sf = idx.files.get(f)
            if sf is None or sf.lang != "java" or sf.is_test:
                continue
            pre = "\n".join(sf.lines[max(0, info["start"] - 8):info["start"] + 1])
            body_head = "\n".join(sf.lines[info["start"] - 1:info["start"] + 3])
            ann = pre + body_head
            if re.search(r"@(Entity|Document|Table|MappedSuperclass)\b", ann) and not re.search(r"@MappedSuperclass", ann):
                t = re.search(r"@Table\(\s*(?:name\s*=\s*)?\"(\w+)\"", ann) or re.search(r"@Document\(\s*(?:collection\s*=\s*)?\"(\w+)\"", ann) or re.search(r"@Entity\(\s*name\s*=\s*\"(\w+)\"", ann)
                self.entities[cls] = (t.group(1) if t else cls, f, info["start"], info["end"], "mongodb" if "@Document" in ann else "sql")
                body = "\n".join(sf.lines[info["start"] - 1:info["end"]])
                for rm in re.finditer(r"@(OneToMany|ManyToMany|ManyToOne|OneToOne)\b(\([^)]*\))?((?:\s*@\w+(?:\((?:[^()]|\([^()]*\))*\))?)*)\s*(?:private|protected|public)?\s*(?:final\s+)?([\w.]+(?:<[^;=]*>)?)\s+(\w+)\s*[;=]", body):
                    kind, args, rest, typ = rm.group(1), rm.group(2) or "", rm.group(3) or "", rm.group(4)
                    eager = "EAGER" in args or (kind in ("ManyToOne", "OneToOne") and "LAZY" not in args)
                    cascade = bool(re.search(r"CascadeType\.(ALL|PERSIST|MERGE|REMOVE)", args))
                    target = re.findall(r"[A-Z]\w*", typ)[-1]
                    self.relations.setdefault(cls, []).append((target, eager, cascade))
                    jt = re.search(r"@JoinTable\(\s*(?:name\s*=\s*)?\"(\w+)\"", rest)
                    if jt:
                        self.relations[cls].append(("table:" + jt.group(1), eager, True))
                    if not eager:        # loaded when the getter is first called on a managed entity
                        self.lazy.setdefault(cls, {})[rm.group(5)] = [target] + (["table:" + jt.group(1)] if jt else [])
            g = C.base_generic(f, cls, REPO_BASES)
            if g:
                self.repos[cls] = g
                for meth, ann, _top, _sig in _annotated_methods(sf.lines, _decl_line(sf.lines, info, cls) + 1, info["end"]):
                    q = re.search(r"@Query\s*\(\s*(?:value\s*=\s*)?\"((?:[^\"\\]|\\.)*)\"", ann)
                    if "@Modifying" in ann:
                        self.repo_ops[(cls, meth)] = "write"
                    elif q:
                        self.repo_ops[(cls, meth)] = "write" if sql_operation(q.group(1)) == "write" else "read"
            if (f, cls) in self.ifaces and "ibatis" in sf.text and ("@Mapper" in self.class_ann[(f, cls)] or any((sf.package or "").startswith(p) for p in mapper_pkgs)):
                ops = {}
                for meth, ann, _top, _sig in _annotated_methods(sf.lines, _decl_line(sf.lines, info, cls) + 1, info["end"]):
                    m = MYBATIS_SQL_RX.search(ann)
                    if m:
                        sql = " ".join(re.findall(r"\"((?:[^\"\\]|\\.)*)\"", m.group(2)))
                        ops[meth] = ("read" if m.group(1) == "Select" else "write", sql_table(sql))
                self.mappers[cls] = ops
                self.mapper_fqn[f"{sf.package}.{cls}" if sf.package else cls] = cls
        if self.mappers:
            self._mapper_xml()
        self.tech = self._engine()
        self._spring_beans(idx)

    def sec_families(self, text):
        """Method-security families enforced for a class in this file: JAX-RS containers enforce @RolesAllowed
        themselves, so a resource file keeps every family."""
        return None if "ws.rs" in text else self.method_sec

    def config(self, path):
        """(properties, active profiles) of the Spring Boot module a source file belongs to."""
        mod = path.split("src/main/")[0] if "src/main/" in path else ""
        if mod not in self._cfg:
            self._cfg[mod] = _app_props(self.idx, mod)
        return self._cfg[mod]

    def _spring_beans(self, idx):
        """Bean registration conditions (@Profile, @ConditionalOnProperty), method-security enablement and
        Spring Data repositories behind domain interfaces."""
        C = idx.classes
        self._cfg = {}
        self.inactive = set()      # (file, cls) whose @Profile / @ConditionalOnProperty is false: never a bean
        self.uncertain = set()     # (file, cls) whose condition cannot be decided from the files
        for key, ann in self.class_ann.items():
            if "@Profile" not in ann and "@ConditionalOnProperty" not in ann:
                continue
            ok = _conditions_hold(ann, *self.config(key[0]))
            (self.inactive if ok is False else self.uncertain if ok is None else set()).add(key)
        if self.inactive:          # an inactive bean neither serves routes nor runs behind an interface
            for k, lst in C.impls.items():
                C.impls[k] = [x for x in lst if x not in self.inactive]
        # @PreAuthorize/@PostAuthorize need prePostEnabled, @Secured securedEnabled, @RolesAllowed jsr250Enabled on an
        # @Enable(Global|Reactive)MethodSecurity of an active configuration (None: no such annotation in the sources)
        self.method_sec = None
        for key, ann in sorted(self.class_ann.items()):
            for m in re.finditer(r"@Enable(Global|Reactive)?MethodSecurity\b(?:\s*\(((?:[^()]|\([^()]*\))*)\))?", ann):
                self.method_sec = self.method_sec if self.method_sec is not None else set()
                if key in self.inactive:
                    continue
                args = m.group(2) or ""
                flag = lambda n, dflt: (re.search(n + r"\s*=\s*(true|false)", args) or [None, dflt])[1] == "true"
                if flag("prePostEnabled", "false" if m.group(1) == "Global" else "true"):
                    self.method_sec.add("prepost")
                if flag("securedEnabled", "false"):
                    self.method_sec.add("secured")
                if flag("jsr250Enabled", "false"):
                    self.method_sec.add("jsr250")
        # Spring Data: `interface SpringDataX extends X, Repository<T, ID>` is the bean behind the domain interface X
        self.domain = {}           # domain interface -> Spring Data repository interface
        self.fragments = {}        # Spring Data repository interface -> [(file, class)] custom implementations
        names = {c: (f, c) for (f, c) in self.ifaces}
        bycls = {}
        for (f, c) in C.classes:
            bycls.setdefault(c, []).append((f, c))
        for (f, cls), info in sorted(C.classes.items()):
            if cls not in self.repos or (f, cls) in self.inactive:
                continue
            bases = [b for b, _g in info.get("bases", ()) if b not in REPO_BASES]
            for b in bases:
                if b in names and b not in self.repos:
                    self.domain.setdefault(b, cls)
            # custom implementations: <repository interface>Impl and <fragment interface>Impl
            self.fragments[cls] = [k for n in [cls] + bases for k in bycls.get(n + "Impl", ()) if k not in self.inactive and k not in self.ifaces]

    def _mapper_xml(self):
        """MyBatis XML mappers: <mapper namespace="pkg.Iface"> <select id="m">SQL</select>."""
        root = self.idx.root
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in IGNORE_DIRS and not d.startswith("."))
            for fn in sorted(filenames):
                if not fn.endswith(".xml"):
                    continue
                rel = os.path.relpath(os.path.join(dirpath, fn), root).replace(os.sep, "/")
                if not self.idx._wanted(rel):
                    continue
                try:
                    text = open(os.path.join(root, rel), encoding="utf-8", errors="replace").read(2_000_000)
                except OSError:
                    continue
                ns = re.search(r"<mapper\s+namespace\s*=\s*\"([\w.$]+)\"", text)
                cls = self.mapper_fqn.get(ns.group(1)) if ns else None
                if cls is None:
                    continue
                frags = {fm.group(1): fm.group(2) for fm in re.finditer(r"<sql\b[^>]*\bid\s*=\s*\"([\w.]+)\"[^>]*>(.*?)</sql\s*>", text, re.S)}
                for m in re.finditer(r"<(select|insert|update|delete)\b[^>]*\bid\s*=\s*\"(\w+)\"[^>]*>(.*?)</\1\s*>", text, re.S):
                    body = m.group(3)
                    for _ in range(3):            # <include refid="x"/> pulls in a <sql id="x"> fragment
                        body = re.sub(r"<include\b[^>]*\brefid\s*=\s*\"([\w.]+)\"[^>]*/?>", lambda im: frags.get(im.group(1), " "), body)
                    sql = re.sub(r"<[^>]+>", " ", body)
                    self.mappers[cls].setdefault(m.group(2), ("read" if m.group(1) == "select" else "write", sql_table(sql)))
                    joins = [j for j in dict.fromkeys(re.findall(r"\bjoin\s+([A-Za-z_][\w.]*)", sql, re.I)) if j != sql_table(sql)]
                    if joins:
                        self.mapper_joins.setdefault(cls, {}).setdefault(m.group(2), joins)

    def _engine(self):
        """Engine from the default application properties, else any single profile, else 'sql'."""
        default, others = set(), set()
        for rel in self.idx.config_files:
            fn = os.path.basename(rel)
            if not fn.startswith("application"):
                continue
            try:
                text = open(os.path.join(self.idx.root, rel), encoding="utf-8", errors="replace").read()
            except OSError:
                continue
            hits = {t for m in re.finditer(r"jdbc:(\w+):", text) for k, t in JDBC_TECH if m.group(1).startswith(k)} | ({"mongodb"} if "mongodb://" in text else set())
            (default if re.match(r"application\.(properties|ya?ml)$", fn) else others).update(hits)
        for pool in (default - {"sql"}, others - {"sql"}):
            if len(pool) == 1:
                return sorted(pool)[0]
        return "sql"

    def related(self, entity, write):
        """Tables a load (eager fetch) or a save (cascade) of `entity` also touches, through JPA mappings."""
        out, seen, todo = [], {entity}, [entity]
        while todo:
            for target, eager, cascade in self.relations.get(todo.pop(), ()):
                if not (cascade if write else eager) or target in seen:
                    continue
                seen.add(target)
                if target.startswith("table:"):
                    out.append(target[6:])
                elif target in self.entities:
                    out.append(self.entities[target][0])
                    todo.append(target)
        return out

    def table(self, entity):
        return self.entities[entity][0] if entity in self.entities else entity


GQL_METHOD_RX = re.compile(r"@(DgsQuery|DgsMutation|DgsData|DgsSubscription|DgsEntityFetcher|QueryMapping|MutationMapping|SchemaMapping|SubscriptionMapping|BatchMapping)\b[^;{]*?\b(\w+)\s*\([^;{]*\)\s*(?:throws[^{]*)?\{", re.S)


def _graphql(repo, facts):
    """Netflix DGS / Spring for GraphQL: one POST /graphql endpoint whose code is every resolver method."""
    resolvers = []
    for sf in sorted(repo.files, key=lambda f: f.path):
        if not re.search(r"@DgsComponent\b|@(?:Query|Mutation|Schema)Mapping\b", sf.text):
            continue
        for m in GQL_METHOD_RX.finditer(sf.text):
            line = sf.line_of_offset(m.start())
            cls = repo.idx.classes.class_at(sf.path, line)
            if cls:
                resolvers.append((sf, line, f"{cls}.{m.group(2)}"))
    if not resolvers:
        return
    sf0, line0, sym0 = resolvers[0]
    facts.add("router", DET, _ev(sf0, line0), file=sf0.path, local="<graphql>", own_prefix="", root=True)
    facts.add("entry_point", DET, _ev(sf0, line0), file=sf0.path, protocol="http", method="POST", path="/graphql", router="<graphql>", route_controls=[],
              handler_file=sf0.path, handler_symbol=sym0, api_style="graphql", resolvers=len(resolvers))
    for sf, line, sym in resolvers[1:]:
        facts.add("route_hook", DET, _ev(sf, line), file=sf0.path, ref=sym, fn_file=sf.path, scope="graphql")


def _read_rel(idx, rel):
    try:
        with open(os.path.join(idx.root, rel), encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return None


def _spring_props(text, yaml):
    """Flat `a.b.c -> value` map from application.properties or a simple application.yml (comments skipped)."""
    out, stack = {}, []
    for raw in text.splitlines():
        line = raw.split(" #")[0].rstrip() if yaml else raw.rstrip()
        if not line.strip() or line.lstrip().startswith(("#", "!")) or line.strip() == "---":
            continue
        if not yaml:
            m = re.match(r"\s*([\w.\-\[\]]+)\s*[=:]\s*(.*)$", line)
            if m:
                out.setdefault(m.group(1), m.group(2).strip())
            continue
        m = re.match(r"^(\s*)([\w.\-]+)\s*:\s*(.*)$", line)
        if not m:
            continue
        ind = len(m.group(1))
        while stack and stack[-1][0] >= ind:
            stack.pop()
        key = ".".join([k for _, k in stack] + [m.group(2)])
        if m.group(3):
            out.setdefault(key, m.group(3).strip())
        else:
            stack.append((ind, m.group(2)))
    return {k: v.strip().strip("'\"") for k, v in out.items()}


def _app_props(idx, mod):
    """Spring Boot externalized configuration of one module: application.properties/.yml, then the
    application-{profile} files of each profile named in spring.profiles.active / spring.profiles.include,
    a profile file overriding the base values (later profiles win). -> (props, active profiles or None
    when no profile is set)."""
    def docs(stem):
        """[(gate or None, props)]: one entry per document of each file (`---` in YAML, `#---` in properties); a document
        with spring.config.activate.on-profile (or the legacy spring.profiles key) applies only under that profile."""
        out = []
        for ext in ("properties", "yml", "yaml"):
            t = _read_rel(idx, f"{mod}src/main/resources/{stem}.{ext}")
            if not t:
                continue
            sep = r"^---\s*$" if ext != "properties" else r"^#---\s*$"
            for part in re.split(sep, t, flags=re.M):
                d = _spring_props(part, ext != "properties")
                gate = d.pop("spring.config.activate.on-profile", None)
                if gate is None and ext != "properties" and "spring.profiles.active" not in d and "spring.profiles.include" not in d:
                    gate = d.pop("spring.profiles", None)
                out.append((gate, d))
        return out

    def gate_holds(gate, active):
        # "prod", "!prod", "prod & cloud", "prod | dev", "prod, dev"; with no active profile only "default" is
        act = set(active) or {"default"}
        one = lambda e: (e[1:].strip() not in act) if e.startswith("!") else (e in act)
        return any(all(one(x.strip().strip("()")) for x in alt.split("&") if x.strip())
                   for alt in re.split(r"[|,]", str(gate).strip("[]")) if alt.strip())

    split = lambda v: [x for x in re.split(r"\s*,\s*", str(v or "").strip("[]")) if x and "${" not in x]
    base_docs = docs("application")
    props = {}
    for gate, d in base_docs:
        if gate is None:
            props.update(d)
    active = split(props.get("spring.profiles.active")) + split(props.get("spring.profiles.include"))
    for gate, d in base_docs:
        if gate is not None and gate_holds(gate, active):
            props.update(d)
    for p in dict.fromkeys(active):
        for gate, d in docs("application-" + p):
            if gate is None or gate_holds(gate, active):
                props.update(d)
    return props, (list(dict.fromkeys(active)) if "spring.profiles.active" in props else None)


def _conditions_hold(ann, props, profiles):
    """True / False / None (unknown) for the @ConditionalOnProperty and @Profile annotations of a bean class:
    @ConditionalOnProperty(prefix, name|value, havingValue, matchIfMissing) matches when the property is set and
    not "false" (or equals havingValue, case-insensitively); @Profile("p") / ("!p") against the active profiles
    (unknown when the files set none)."""
    verdict = True
    for m in re.finditer(r"@ConditionalOnProperty\s*\(((?:[^()]|\([^()]*\))*)\)", ann):
        a = m.group(1)
        pre = re.search(r"\bprefix\s*=\s*\"([^\"]*)\"", a)
        nm = re.search(r"\b(?:name|value)\s*=\s*(\{[^}]*\}|\"[^\"]*\")", a) or re.match(r"\s*(\{[^}]*\}|\"[^\"]*\")", a)
        hv = re.search(r"\bhavingValue\s*=\s*\"([^\"]*)\"", a)
        mim = re.search(r"\bmatchIfMissing\s*=\s*(true|false)", a)
        if not nm:
            return None
        for name in re.findall(r"\"([^\"]*)\"", nm.group(1)):
            key = (pre.group(1).rstrip(".") + "." if pre and pre.group(1) else "") + name
            val = props.get(key)
            if val is None:
                ok = bool(mim and mim.group(1) == "true")
            elif "${" in val:
                return None
            else:
                ok = val.strip().lower() == hv.group(1).lower() if hv and hv.group(1) else val.strip().lower() != "false"
            if not ok:
                verdict = False
    pm = re.search(r"@Profile\s*\(\s*(?:value\s*=\s*)?(\{[^}]*\}|\"[^\"]*\")", ann)
    if pm:
        exprs = re.findall(r"\"([^\"]*)\"", pm.group(1))
        if profiles is None or any(re.search(r"[&|()]", e) for e in exprs):
            # no spring.profiles.active in the files: the profiles may come from the environment or the command line
            return None if verdict else False
        active = profiles or ["default"]
        if not any((e[1:] not in active) if e.startswith("!") else (e in active) for e in exprs):
            verdict = False
    return verdict


# Actuator endpoints that exist without extra beans or dependencies (Spring Boot 2.x/3.x), and whether each only
# reports health or telemetry (infrastructure) or exposes internals (a management entry point).
ACTUATOR_ENDPOINTS = {"health": True, "info": True, "metrics": True, "beans": False, "caches": False, "conditions": False,
                      "configprops": False, "env": False, "heapdump": False, "loggers": False, "mappings": False,
                      "scheduledtasks": False, "threaddump": False}
ACTUATOR_EXTRA_METHODS = {"loggers": [("POST", "/:param")], "caches": [("DELETE", ""), ("DELETE", "/:param")]}


def _provided(repo, facts):
    """Routes Spring Boot starters register themselves: Actuator endpoints (as exposed by the
    management.* properties of the application's module) and the DGS GraphiQL page and schema document."""
    apps = {}            # one application per module: each has its own build file, properties and context path
    for sf in sorted(repo.files, key=lambda f: f.path):
        if "@SpringBootApplication" in sf.text and not re.search(r"(?:^|/)src/(?:test|it|integrationTest)\w*/", sf.path):
            apps.setdefault(sf.path.split("src/main/")[0] if "src/main/" in sf.path else "", sf)
    for mod, app in apps.items():
        # several applications: each context path covers only its own module, whether or not the modules are
        # deployed as separate services
        _provided_app(repo, facts, app, mod, scoped=len(apps) > 1)


def _provided_app(repo, facts, app, mod, scoped=False):
    idx = repo.idx
    builds = {}
    for d in dict.fromkeys([mod, ""]):
        for name in ("pom.xml", "build.gradle", "build.gradle.kts"):
            t = _read_rel(idx, d + name)
            if t:
                builds[d + name] = t
    props, _profiles = _app_props(idx, mod)
    listval = lambda k: [x for x in re.split(r"\s*,\s*", props.get(k, "").strip("[]")) if x]
    cp = str(props.get("server.servlet.context-path", props.get("server.servlet.contextPath", ""))).strip().strip("'\"")
    if re.fullmatch(r"/[\w/.-]+", cp):          # every route of the application, its own and the starters', sits under it
        facts.add("global_prefix", DET, _ev(app, 1), file=app.path, prefix=cp.rstrip("/"), **({"module_dir": mod} if scoped else {}))
    routes, conditional, mgmt_router, done = [], set(), None, set()
    for rel, text in builds.items():
        lines = text.splitlines()
        m = re.search(r"spring-boot-starter-actuator", text)
        if m and "actuator" not in done:
            done.add("actuator")
            ln = text[:m.start()].count("\n") + 1
            base = props.get("management.endpoints.web.base-path", "/actuator").rstrip("/")
            inc = listval("management.endpoints.web.exposure.include") or ["health"]   # Boot 2+ default: only health over HTTP
            exc = set(listval("management.endpoints.web.exposure.exclude"))
            known = dict(ACTUATOR_ENDPOINTS)
            bv = re.search(r"spring-boot-starter-parent</artifactId>\s*<version>(\d+)\.(\d+)|org\.springframework\.boot['\"]?\)?\s*version\s*['\"](\d+)\.(\d+)", " ".join(builds.values()))
            boot = tuple(int(x) for x in (bv.groups()[:2] if bv and bv.group(1) else bv.groups()[2:] if bv else ())) or (0, 0)
            if boot >= (3, 4):
                known.pop("heapdump")          # access defaults to NONE from Boot 3.4: `*` alone does not expose it
            if boot >= (3, 3):
                known["sbom"] = False
            if re.search(r"micrometer-registry-prometheus", " ".join(builds.values())):
                known["prometheus"] = True
            exposed = [e for e in (sorted(known) if "*" in inc else inc) if e not in exc and (e in known or "*" not in inc)]
            mport = str(props.get("management.server.port", props.get("management.port", ""))).strip()
            if mport == "-1":             # the management endpoints are not served over HTTP at all
                exposed, base = [], None
            elif mport and mport != str(props.get("server.port", "8080")).strip():
                # a separate management server: its own child context, outside server.servlet.context-path
                mgmt_router = props.get("management.server.base-path", props.get("management.server.servlet.context-path", "")).rstrip("/")
            if base is not None:
                routes.append(("GET", base or "/", True, "spring-boot-starter-actuator", rel, lines, ln))
            for e in exposed:
                infra = known.get(e, False)
                routes.append(("GET", f"{base}/{e}", infra, "spring-boot-starter-actuator", rel, lines, ln))
                for meth, suffix in ACTUATOR_EXTRA_METHODS.get(e, ()):
                    routes.append((meth, f"{base}/{e}{suffix}", False, "spring-boot-starter-actuator", rel, lines, ln))
        # build-file comments are not dependencies; Spring reads booleans case-insensitively
        btext = re.sub(r"<!--.*?-->", lambda mm: re.sub(r"[^\n]", " ", mm.group(0)), re.sub(r"(?m)^(\s*)//.*$", r"\1", text), flags=re.S)
        off = lambda k: str(props.get(k, "")).strip().lower() == "false"
        m = re.search(r"springdoc-openapi-(?:starter-(?:webmvc|webflux)-(?:ui|api)|ui\b|webmvc-core|webflux-core|webflux-ui)", btext)
        if m and not off("springdoc.api-docs.enabled") and not any(r[3] == "springdoc-openapi" for r in routes):
            ln = btext[:m.start()].count("\n") + 1
            docs = props.get("springdoc.api-docs.path", "/v3/api-docs")
            routes.append(("GET", docs, True, "springdoc-openapi", rel, lines, ln))
            routes.append(("GET", docs + ".yaml", True, "springdoc-openapi", rel, lines, ln))
            if any("GroupedOpenApi" in f.text for f in repo.files) or any(k.startswith("springdoc.group-configs") for k in props):
                routes.append(("GET", docs.rstrip("/") + "/{group}", True, "springdoc-openapi", rel, lines, ln))   # one document per API group
            if re.search(r"springdoc-openapi(?:-starter-webmvc|-starter-webflux|-webflux)?-ui", btext) and not off("springdoc.swagger-ui.enabled"):
                ui = props.get("springdoc.swagger-ui.path", "/swagger-ui.html")
                routes.append(("GET", ui, True, "springdoc-openapi", rel, lines, ln))
                routes.append(("GET", docs.rstrip("/") + "/swagger-config", True, "springdoc-openapi", rel, lines, ln))
                routes.append(("GET", ui.rsplit("/", 1)[0] + "/swagger-ui/*", True, "springdoc-openapi", rel, lines, ln))   # resources sit beside the page
        m = re.search(r"(?m)^(?!.*\btest\w*\b).*com\.h2database|<artifactId>h2</artifactId>(?![^<]*(?:<(?!/dependency>)[^<]*)*<scope>\s*test)", btext)
        h2 = str(props.get("spring.h2.console.enabled", "")).strip().lower()
        devtools = h2 == "" and "spring-boot-devtools" in btext      # devtools turns the console on while it is on the classpath
        # H2ConsoleAutoConfiguration is @ConditionalOnWebApplication(type = SERVLET): a WebFlux application has no console
        allb = " ".join(builds.values())
        reactive = re.search(r"webflux", allb) and not re.search(r"spring-boot-starter-web\b(?!flux)|spring-boot-starter-jersey|webmvc|servlet-api|spring-boot-starter-(?:tomcat|jetty|undertow)\b", allb)
        if m and not reactive and (h2 == "true" or devtools) and not any(r[3] == "h2 console" for r in routes):
            ln = btext[:m.start()].count("\n") + 1      # a database console in the application: a management entry point
            routes.append(("ANY", props.get("spring.h2.console.path", "/h2-console").rstrip("/") + "/*", False, "h2 console", rel, lines, ln))
            if devtools:
                conditional.add(routes[-1][1])
        m = re.search(r"graphql-dgs-spring-boot-starter", text)
        if m and props.get("dgs.graphql.graphiql.enabled") != "false" and not any(r[3] == "graphql-dgs-spring-boot-starter" for r in routes):
            ln = text[:m.start()].count("\n") + 1
            routes.append(("GET", props.get("dgs.graphql.graphiql.path", "/graphiql"), True, "graphql-dgs-spring-boot-starter", rel, lines, ln))
            if props.get("dgs.graphql.schema-json.enabled") != "false":
                routes.append(("ANY", props.get("dgs.graphql.schema-json.path", "/schema.json"), True, "graphql-dgs-spring-boot-starter", rel, lines, ln))
    if not routes:
        return
    facts.add("router", DET, _ev(app, 1), file=app.path, local="<provided>", own_prefix="", root=True)
    if mgmt_router is not None:
        facts.add("router", DET, _ev(app, 1), file=app.path, local="<management>", own_prefix=mgmt_router, root=True, no_global_prefix=True)
    for meth, path, infra, pkg, rel, lines, ln in routes:
        router = "<management>" if mgmt_router is not None and pkg == "spring-boot-starter-actuator" else "<provided>"
        facts.add("entry_point", DET, text_evidence(rel, lines, ln, None, DET), file=app.path, protocol="http", method=meth, path=path, router=router,
                  route_controls=[], handler_scope="provided", provided_by=pkg, infrastructure=infra, **({"conditional": True} if path in conditional else {}))


OAG_VERBS = ("get", "put", "post", "delete", "patch", "head", "options", "trace")


def _oag_camelize(word):
    """openapi-generator camelize(sanitizeName(x)): every run of letters and digits, first letter upper-cased."""
    return "".join(p[:1].upper() + p[1:] for p in re.split(r"[^A-Za-z0-9]+", word) if p)


JAVA_RESERVED = set("abstract assert boolean break byte case catch char class const continue default do double else enum extends "
                    "final finally float for goto if implements import instanceof int interface long native new package private "
                    "protected public return short static strictfp super switch synchronized this throw throws transient try void "
                    "volatile while true false null".split())


def _oag_operation_id(opid, verb, path):
    """The Java method openapi-generator names an operation: DefaultCodegen.getOrGenerateOperationId (no operationId:
    the path segments without braces, then the HTTP method, each later part camelized: GET /pets/{id} -> petsIdGet;
    GET / -> rootGet), then AbstractJavaCodegen.toOperationId: camelize(sanitizeName(x), lower first letter), with
    "call_" prefixed to a reserved word or a leading digit."""
    if not opid or not str(opid).strip():
        tmp = re.sub(r"[{}]", "", path)
        parts = [p for p in (tmp + "/" + verb).split("/") if p]
        opid = ("root" if tmp == "/" else "") + "".join(
            (p[:1].lower() + p[1:]) if k == 0 and tmp != "/" else (p[:1].upper() + p[1:]) for k, p in enumerate(parts))
    words = [w for w in re.split(r"[^A-Za-z0-9]+", str(opid)) if w]
    name = "".join(w[:1].upper() + w[1:] for w in words)
    name = name[:1].lower() + name[1:]
    if name in JAVA_RESERVED or re.match(r"\d", name):
        name = "call" + name[:1].upper() + name[1:]
    return name


def _oag_configs(idx):
    """openapi-generator `spring` server generations declared in Maven (openapi-generator-maven-plugin) or Gradle
    (org.openapi.generator, openApiGenerate {}) build files -> [dict(build, spec, api_package, interface_only,
    delegate, use_tags, suffix, mapping_mode)]. Feign / HTTP-interface libraries generate clients and are skipped."""
    out, root = [], idx.root
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORE_DIRS and not d.startswith("."))
        for fn in sorted(filenames):
            if fn not in ("pom.xml", "build.gradle", "build.gradle.kts"):
                continue
            rel = os.path.relpath(os.path.join(dirpath, fn), root).replace(os.sep, "/")
            text = _read_rel(idx, rel) or ""
            if "openapi" not in text:
                continue
            bdir = os.path.dirname(rel)
            if fn == "pom.xml":
                text = re.sub(r"<!--.*?-->", " ", text, flags=re.S)
                pprops = dict(re.findall(r"<([\w.\-]+)>([^<]*)</\1>", (re.search(r"<properties>(.*?)</properties>", text, re.S) or [None, ""])[1]))
                for pm in re.finditer(r"<plugin>((?:(?!</plugin>).)*openapi-generator-maven-plugin(?:(?!</plugin>).)*)</plugin>", text, re.S):
                    plugin = pm.group(1)
                    base = (re.search(r"<configuration>(.*?)</configuration>", re.sub(r"<executions>.*?</executions>", " ", plugin, flags=re.S), re.S) or [None, ""])[1]
                    for conf in [c.group(1) for c in re.finditer(r"<execution>.*?<configuration>(.*?)</configuration>.*?</execution>", plugin, re.S)] or [""]:
                        txt = conf + "\n" + base
                        get = lambda k, txt=txt: (re.search(r"<" + k + r">\s*([^<]*?)\s*</" + k + ">", txt) or [None, None])[1]
                        out.append(dict(build=rel, dir=bdir, generator=get("generatorName"), library=get("library"), spec=get("inputSpec"),
                                        api_package=get("apiPackage"), props=pprops, opt=get))
            else:
                bm = re.search(r"openApiGenerate\s*\{", text) or re.search(r"\bGenerateTask\b[^{]*\{", text)
                if not bm:
                    continue
                body = _call_args("(" + text[bm.end():].replace("{", "(").replace("}", ")"))
                body = text[bm.end():bm.end() + len(body)]

                def get(k, body=body):
                    m = re.search(r"\b" + k + r"\s*(?:=|\.set\(|\s)\s*[\"']([^\"']*)[\"']", body) or \
                        re.search(r"[\"']?\b" + k + r"[\"']?\s*(?::|to|=)\s*[\"']([^\"']*)[\"']", body)
                    return m.group(1) if m else None
                out.append(dict(build=rel, dir=bdir, generator=get("generatorName"), library=get("library"), spec=get("inputSpec"),
                                api_package=get("apiPackage"), props={}, opt=get))
    res = []
    for c in out:
        if (c["generator"] or "").strip() != "spring" or (c["library"] or "") in ("spring-cloud", "spring-http-interface") or not c["spec"]:
            continue
        opt = c["opt"]
        spec = c["spec"]
        for k, v in c["props"].items():
            spec = spec.replace("${" + k + "}", v)
        # Gradle rootDir / Maven maven.multiModuleProjectDirectory: the root project (the nearest enclosing directory with a
        # settings.gradle, else the checkout root); projectDir / project.basedir: the module declaring the generation
        base_dir = c["dir"]
        if re.match(r"\s*(?:\$\{?(?:rootDir|project\.rootDir|rootProject\.projectDir)\}?|\$\{maven\.multiModuleProjectDirectory\})", spec):
            base_dir, d = "", c["dir"]
            while d:
                if any(os.path.isfile(os.path.join(idx.root, d, f)) for f in ("settings.gradle", "settings.gradle.kts")):
                    base_dir = d
                    break
                d = os.path.dirname(d)
        spec = re.sub(r"\$\{(?:project\.basedir|basedir|projectDir|project\.projectDir|rootDir|project\.rootDir|rootProject\.projectDir|maven\.multiModuleProjectDirectory)\}|\$(?:projectDir|rootDir)\b", "", spec)
        if "${" in spec or "://" in spec:
            continue
        spec = spec.lstrip("/") if spec.startswith("/") else spec
        path = os.path.normpath(os.path.join(base_dir, spec)).replace(os.sep, "/")
        is_true = lambda k, d="false": str(opt(k) or d).strip().lower() == "true"
        if any(r["spec"] == path and r["api_package"] == (c["api_package"] or "org.openapitools.api") for r in res):
            continue          # the same generation declared in pluginManagement and plugins
        res.append(dict(build=c["build"], spec=path, api_package=c["api_package"] or "org.openapitools.api", interface_only=is_true("interfaceOnly"),
                        delegate=is_true("delegatePattern"), use_tags=is_true("useTags"), suffix=opt("apiNameSuffix") or "Api",
                        mapping_mode=(opt("requestMappingMode") or "controller").strip()))
    return res


def _oag_operations(idx, cfg):
    """{generated interface name: [(verb, path, operationId, spec line)]}, server base path, spec lines."""
    import yaml
    text = _read_rel(idx, cfg["spec"])
    if not text:
        return {}, "", []
    try:
        doc = yaml.safe_load(text)
    except Exception:
        return {}, "", []
    if not isinstance(doc, dict) or not isinstance(doc.get("paths"), dict):
        return {}, "", []
    lines = text.splitlines()
    servers = doc.get("servers") or []
    url = servers[0].get("url", "") if servers and isinstance(servers[0], dict) else doc.get("basePath", "") or ""
    base = re.sub(r"^\w+://[^/]*", "", str(url)).rstrip("/")
    groups = {}
    for path, item in doc["paths"].items():
        if not isinstance(item, dict):
            continue
        if isinstance(item.get("$ref"), str) and not item["$ref"].startswith("#"):    # a path item in another file
            sub = _read_rel(idx, os.path.normpath(os.path.join(os.path.dirname(cfg["spec"]), item["$ref"].split("#")[0])).replace(os.sep, "/"))
            try:
                item = yaml.safe_load(sub) if sub else {}
            except Exception:
                item = {}
            item = item if isinstance(item, dict) else {}
        ln = next((k + 1 for k, l in enumerate(lines) if re.match(r"\s*[\"']?" + re.escape(str(path)) + r"[\"']?\s*:", l)), 1)
        for verb in OAG_VERBS:
            op = item.get(verb)
            if not isinstance(op, dict):
                continue
            opid = _oag_operation_id(op.get("operationId"), verb, str(path))
            if cfg["use_tags"]:
                names = [_oag_camelize(str(t)) for t in (op.get("tags") or ["default"])]
            else:       # SpringCodegen: one interface per first path segment
                seg = str(path).lstrip("/").split("/")[0]
                names = [_oag_camelize(seg) or "Default"]
            for n in dict.fromkeys(names):
                groups.setdefault(n + cfg["suffix"], []).append((verb.upper(), str(path), opid, ln))
    return groups, base, lines


def _openapi_generated(idx, repo, facts):
    """openapi-generator (generatorName spring) writes the API interfaces at build time from an OpenAPI document:
    each operation is a mapping (HTTP method + path, method named after operationId) on the interface of its tag
    (useTags) or of its first path segment. With interfaceOnly, the @Controller classes that implement an interface
    serve its operations under their own class-level @RequestMapping; with delegatePattern, the generated controller
    serves them under the document's server path and calls the class implementing <Name>Delegate."""
    for cfg in _oag_configs(idx):
        groups, base, slines = _oag_operations(idx, cfg)
        if not groups:
            continue
        pkg = cfg["api_package"]
        for iface, ops in sorted(groups.items()):
            if any(c == iface for (_f, c) in repo.ifaces):
                continue                         # the generated sources are checked in: read as ordinary code
            impl_name = iface + "Delegate" if cfg["delegate"] and not cfg["interface_only"] else iface
            for f2, c2 in idx.classes.impls.get(impl_name, ()):
                sf2 = idx.files.get(f2)
                if sf2 is None or sf2.lang != "java" or sf2.is_test or (f2, c2) in repo.ifaces:
                    continue
                if not (sf2.package == pkg or re.search(r"^\s*import\s+" + re.escape(pkg) + r"\.(?:" + re.escape(impl_name) + r"|\*)\s*;", sf2.text, re.M)):
                    continue
                info = idx.classes.classes[(f2, c2)]
                ann2 = repo.class_ann.get((f2, c2), "")
                fams = repo.sec_families(sf2.text)
                if impl_name == iface:
                    if not re.search(r"@(Rest)?Controller\b", ann2):
                        continue
                    own = any(m.group(1) == "Request" for m in MAPPING_RX.finditer(ann2))
                    # the interface carries @RequestMapping(base path) only in requestMappingMode api_interface,
                    # and the controller's own class-level mapping replaces it
                    prefix = base if cfg["mapping_mode"] == "api_interface" and not own else ""
                    router = c2
                else:
                    prefix, router = base, f"<openapi:{iface}>"
                    facts.add("router", DET, text_evidence(cfg["spec"], slines, 1, None, DET), file=f2, local=router, own_prefix="", root=True)
                csec, _ = _security(ann2, families=fams)
                cctl = [(k, n, info["start"], fam, f2) for k, n, fam in csec]
                methods = {name: (ann, sig) for name, ann, _top, sig in _annotated_methods(sf2.lines, info["start"] + 1, info["end"])}
                for verb, path, opid, ln in ops:
                    mann, sig = methods.get(opid, ("", None))
                    if sig is None:
                        sig = next((k + 1 for k in range(info["start"], info["end"]) if re.search(r"[\w>\]]\s+" + re.escape(opid) + r"\s*\(", sf2.lines[k])), None)
                    sec, opened = _security(mann, skip=(), families=fams)
                    cids = [facts.add("control", DET, _ev(sf2, sig or info["start"]), file=f2, control_kind=k, name=n, scope="route") for k, n, _f in sec]
                    r = _router_for(idx, repo, facts, f2, router, opened, cctl) if router == c2 else router
                    full = (prefix.rstrip("/") + "/" + path.lstrip("/")) if prefix else path
                    facts.add("entry_point", DET, _ev(sf2, sig or info["start"]) if sig else text_evidence(cfg["spec"], slines, ln, None, DET), file=f2, protocol="http",
                              method=verb, path=full, router=r, route_controls=cids, handler_file=f2, handler_symbol=f"{c2}.{opid}", generated_from=cfg["spec"])


def run(idx, facts):
    repo = _Repo(idx)
    if not repo.files:
        return
    _graphql(repo, facts)
    _provided(repo, facts)
    for cls, (table, f, start, end, kind) in sorted(repo.entities.items()):
        sf = idx.files[f]
        facts.add("store_access", DET, _ev(sf, start), file=f, technology="mongodb" if kind == "mongodb" else repo.tech, operation="model_definition", logical_name=table)
        fields = [{"name": m.group(2), "type": m.group(1)[:30]} for m in re.finditer(r"^\s*(?:private|protected|public)\s+(?:final\s+)?([\w<>\[\], ?.]+?)\s+(\w+)\s*(?:=[^;]*)?;", "\n".join(sf.lines[start - 1:end]), re.M)]
        if fields:
            facts.add("schema", DET, _ev(sf, start, end), file=f, name=table, fields=fields, schema_kind="model", class_name=cls)
    for rel in idx.config_files:   # plaintext datasource passwords
        fn = os.path.basename(rel)
        if fn.startswith("application") and fn.endswith(".properties"):
            try:
                lines = open(os.path.join(idx.root, rel), encoding="utf-8", errors="replace").read().splitlines()
            except OSError:
                continue
            for i, l in enumerate(lines, 1):
                m = re.match(r"\s*([\w.-]*(?:password|secret|api-key|apikey|token)[\w.-]*)\s*[=:]\s*(.+)$", l, re.I)
                if m:
                    val = m.group(2).strip()
                    dm = re.match(r"^\$\{[^:}]+:(.+)\}$", val)
                    lit = dm.group(1) if dm else (None if val.startswith("${") else val)
                    if lit and len(lit) >= 3 and not re.search(r"(changeme|example|your)", lit, re.I):
                        facts.add("weakness", DET, text_evidence(rel, lines, i, detector=DET), file=rel, weakness_kind="plaintext_credentials", name=f"{m.group(1)} has a literal {'default ' if dm else ''}value in {fn}")
    for sf in repo.files:
        _file(idx, sf, facts, repo)
    _openapi_generated(idx, repo, facts)


def _own_prefix(ann):
    """Class-level path prefix: Spring @RequestMapping, else JAX-RS @Path."""
    mm = next((m for m in MAPPING_RX.finditer(ann) if m.group(1) == "Request"), None)
    if mm:
        return _paths(mm.group(2))[0]
    pm = JAXRS_PATH_RX.search(ann)
    return pm.group(1) if pm else ""


def _method_ann(sf, info, method):
    """Annotation text on `method` inside the class span (an implementation without mapping annotations)."""
    for name, ann, _top, _sig in _annotated_methods(sf.lines, info["start"] + 1, info["end"]):
        if name == method:
            return ann
    return ""


def _implementations(idx, repo, cls, method, ctl, opened, iface_prefix, iface_controls):
    """Mappings declared on an interface are served by the controllers that implement it: one target
    per implementation -> (file, class, prefix to fold into the path, route controls, opened families,
    class-level controls)."""
    out = []
    for f2, c2 in idx.classes.impls.get(cls, ()):
        sf2 = idx.files.get(f2)
        if sf2 is None or sf2.lang != "java" or sf2.is_test or (f2, c2) in repo.ifaces:
            continue
        info = idx.classes.classes[(f2, c2)]
        ann2 = repo.class_ann.get((f2, c2), "")
        own = any(m.group(1) == "Request" for m in MAPPING_RX.finditer(ann2))
        sec, op2 = _security(_method_ann(sf2, info, method), skip=(), families=repo.sec_families(sf2.text))
        csec, _ = _security(ann2, families=repo.sec_families(sf2.text))
        cctl = [(k, n, info["start"], fam, f2) for k, n, fam in csec]
        inherited = [(k, n) for k, n, _l, fam, _f in iface_controls if fam not in (opened | op2)]     # class-level security on the interface
        out.append((f2, c2, "" if own else iface_prefix, ctl + [(k, n) for k, n, _f in sec] + inherited, opened | op2, cctl))
    return out


def _router_for(idx, repo, facts, rfile, rcls, opened, cctl):
    """The router an entry point hangs from: the class itself, or, when the handler's own annotation
    lets everyone through (permitAll(), @PermitAll), a sibling router that carries only the class-level
    controls of the other families -- in Spring the method-level annotation replaces the class-level one."""
    lifted = sorted({c[3] for c in cctl if c[3] and c[3] in opened})
    if not lifted:
        return rcls
    var = f"{rcls}#lifts:{'+'.join(lifted)}"
    if (rfile, var) not in repo.variants:
        repo.variants.add((rfile, var))
        info = idx.classes.classes.get((rfile, rcls))
        rsf = idx.files[rfile]
        facts.add("router", DET, _ev(rsf, info["start"] if info else 1), file=rfile, local=var, own_prefix=_own_prefix(repo.class_ann.get((rfile, rcls), "")), root=True)
        for kind, name, ln, fam, cfile in cctl:
            if fam not in lifted:
                facts.add("control", DET, _ev(idx.files[cfile], ln), file=cfile, control_kind=kind, name=name, scope="router", router=var, router_file=rfile, ordered=False)
    return var


def _client(sf, facts, cls, ann, args, ln, methods):
    """@FeignClient / @HttpExchange interfaces call another service: one outbound call per mapped method
    (so callers of the client method reach it), else one for the interface."""
    um = re.search(r"(?:\burl\s*=\s*|\bvalue\s*=\s*|^\s*)\"(https?://[^\"]+)\"", args)
    nm = re.search(r"\b(?:name|value)\s*=\s*\"([^\"]+)\"", args) or re.match(r"\s*\"([^\"]+)\"", args)
    host, scheme = host_of_url(um.group(1)) if um else (None, None)
    if not host:
        host = f"svc:{nm.group(1)}" if nm and ann == "FeignClient" and not nm.group(1).startswith(("http", "$", "/")) else "variable:" + cls
    spots = sorted({(m[6], m[1]) for m in methods}) or [(ln, None)]
    for line, _meth in spots:
        facts.add("outbound_call", DET, _ev(sf, line), file=sf.path, protocol=scheme or "http", operation="feign client" if ann == "FeignClient" else "http interface client",
                  sdk_service=None, host=host, entity_kind="system", package="feign" if ann == "FeignClient" else "spring-http-interface")
    if scheme == "http" and not is_local(host):
        facts.add("weakness", DET, _ev(sf, ln), file=sf.path, weakness_kind="unencrypted_transport", name=f"plain http:// to {host}")


FN_ROUTE_RX = re.compile(r"(?:\broute|\.andRoute)\(\s*(?:RequestPredicates\.)?(GET|POST|PUT|DELETE|PATCH)\(\s*\"([^\"]*)\"\s*\)\s*,\s*(\w+)::(\w+)"
                         r"|\.(GET|POST|PUT|DELETE|PATCH)\(\s*\"([^\"]*)\"\s*,\s*(\w+)::(\w+)")


def _functional_routes(idx, sf, facts):
    """WebFlux / WebMvc.fn: route(GET("/p"), h::m).andRoute(...) and RouterFunctions.route().GET("/p", h::m)."""
    text = sf.text
    C = idx.classes
    routers = set()
    for m in FN_ROUTE_RX.finditer(text):
        verb, path, var, meth = (m.group(1), m.group(2), m.group(3), m.group(4)) if m.group(1) else (m.group(5), m.group(6), m.group(7), m.group(8))
        line = sf.line_of_offset(m.start())
        here = C.class_at(sf.path, line)
        if var == "this":
            typ = here
        else:
            decls = [d.group(1) for d in re.finditer(r"\b([A-Z]\w*)(?:<[^<>]*>)?\s+" + re.escape(var) + r"\b", text[:m.start()])]
            typ = decls[-1] if decls else (C.field_type(sf.path, here, var) or (None,))[0] if here else None
        tf = idx.type_file(sf, typ) if typ else None
        local = f"<functional:{here or sf.path}>"
        if local not in routers:
            routers.add(local)
            facts.add("router", DET, _ev(sf, line), file=sf.path, local=local, own_prefix="", root=True)
        facts.add("entry_point", DET, _ev(sf, line), file=sf.path, protocol="http", method=verb, path=path, router=local, route_controls=[],
                  handler_file=tf or sf.path, handler_symbol=f"{typ or here}.{meth}")
    nm = re.search(r"\bnest\(|\.nest\(|\.path\(\s*\"", text)
    if nm:
        facts.add("unresolved", DET, _ev(sf, sf.line_of_offset(nm.start())), file=sf.path, detail="RouterFunction nest()/path() prefixes are not applied to the functional routes in this file")


def _lazy_loads(sf, facts, repo):
    """`user.getRoles()` on a variable declared as the entity: a LAZY relation is fetched at that call."""
    if not repo.lazy:
        return
    text = sf.text
    for ent, fields in sorted(repo.lazy.items()):
        if ent not in text or sf.path == repo.entities.get(ent, (0, ""))[1]:
            continue
        # declarations of the entity type: (offset, name, managed). A @RequestBody / @ModelAttribute parameter is built by
        # the request binder and a `new Ent(..)` local by the code: neither is attached to a persistence context
        decls = []
        for d in re.finditer(r"\b" + re.escape(ent) + r"\s+(\w+)\s*([,)=;:])", text):
            before = text[max(0, d.start() - 200):d.start()]
            bound = re.search(r"@(?:RequestBody|ModelAttribute|RequestPart)\b(?:\s*\([^()]*\))?\s*(?:@[\w.]+(?:\s*\([^()]*\))?\s*)*(?:final\s+)?$", before)
            new = d.group(2) == "=" and re.match(r"\s*new\s+" + re.escape(ent) + r"\b", text[d.end():])
            decls.append((d.start(), d.group(1), not (bound or new)))
        if not decls:
            continue
        seen = set()
        for field, targets in sorted(fields.items()):
            getter = "get" + field[0].upper() + field[1:]
            for m in re.finditer(r"(?<![\w.])(\w+)\s*\.\s*" + getter + r"\s*\(\s*\)", text):
                decl = [x for x in decls if x[1] == m.group(1) and x[0] < m.start()]
                if not decl or not decl[-1][2]:       # not an entity variable, or the nearest declaration is a detached one
                    continue
                line = sf.line_of_offset(m.start())
                for t in targets:
                    name = t[6:] if t.startswith("table:") else repo.table(t)
                    if (line, name) in seen:
                        continue
                    seen.add((line, name))
                    facts.add("store_access", DET, _ev(sf, line), file=sf.path, technology=repo.tech, operation="read", logical_name=name, method=getter, via="jpa_lazy")


def _file(idx, sf, facts, repo):
    _lazy_loads(sf, facts, repo)
    for fm in re.finditer(r"\bclass\s+(\w+)[^{]*\b(?:extends\s+(?:OncePerRequestFilter|GenericFilterBean)|implements\s+[^{]*\b(?:Filter|HandlerInterceptor))\b", sf.text):
        hm = re.search(r"\b(doFilterInternal|doFilter|preHandle)\s*\(", sf.text[fm.end():])
        if hm:                                    # a servlet filter or interceptor runs for the routes of its application
            facts.add("route_hook", DET, _ev(sf, sf.line_of_offset(fm.start())), file=sf.path, ref=f"{fm.group(1)}.{hm.group(1)}", scope="use")
    text, lines = sf.text, sf.lines
    C = idx.classes
    for spec, line, _names in sf.imports:
        hit = next((t for imp, t in STORE_IMPORTS if spec.startswith(imp)), None)
        if hit:
            facts.add("store_access", DET, _ev(sf, line), file=sf.path, technology=hit, operation="client_init", package=spec)
        sdk = next((v for imp, v in SDK_IMPORTS if spec.startswith(imp)), None)
        if sdk:
            facts.add("outbound_call", DET, _ev(sf, line), file=sf.path, protocol="smtp" if "SMTP" in sdk[0] else "https", operation="sdk_import", sdk_service=sdk[0], host=sdk[1], entity_kind=sdk[2], package=spec)
    if "@SpringBootApplication" in text:
        facts.add("app", DET, _ev(sf, sf.line_of_offset(text.index("@SpringBootApplication"))), file=sf.path, framework="spring-boot")
    # ---- Spring Security filter chain: a service-wide, path-conditional control
    chain = re.search(r"(authorizeHttpRequests|authorizeRequests|authorizeExchange)", text)
    ccls = C.class_at(sf.path, sf.line_of_offset(chain.start())) if chain else None
    # a configuration whose @Profile / @ConditionalOnProperty is false registers no filter chain
    off_chain = (sf.path, ccls) in repo.inactive
    cond_chain = (sf.path, ccls) in repo.uncertain
    if "org.springframework.security" in text and chain and not off_chain:
        ln = sf.line_of_offset(chain.start())
        rules = list(re.finditer(SEC_RULE_RX, text))
        if rules:
            earlier = []
            for r in rules:                       # first matching rule wins, as in Spring Security
                if r.group(3) is None:
                    args = r.group(1)
                    meth = re.match(r"\s*HttpMethod\.(\w+)", args)
                    pats = re.findall(r"\"([^\"]*)\"", args) or ["/**"]
                    routes = [(meth.group(1) if meth else "ANY", pt) for pt in pats]
                    verdict = r.group(2)
                else:
                    routes, verdict = [("ANY", "/**")], r.group(3)
                kind = "authn" if verdict in ("authenticated", "fullyAuthenticated") else "authz" if verdict in ("hasRole", "hasAnyRole", "hasAuthority", "hasAnyAuthority", "access", "denyAll") else None
                if kind:
                    facts.add("control", DET, _ev(sf, sf.line_of_offset(r.start())), file=sf.path, control_kind=kind, scope="service",
                              name=f"Spring Security {verdict}({', '.join(p for _m, p in routes)})"[:60], routes=routes, except_routes=list(earlier), **({"conditional": True} if cond_chain else {}))
                earlier += routes
        elif re.search(r"\.authenticated\(\)|hasRole|hasAuthority|hasAnyRole", text):
            # rules the matcher parser could not read: role checks are authorization, authenticated() is authentication
            if re.search(r"hasRole|hasAnyRole|hasAuthority|hasAnyAuthority", text):
                facts.add("control", DET, _ev(sf, ln), file=sf.path, control_kind="authz", name="Spring Security filter chain (roles)", scope="service", conditional=cond_chain or bool(re.search(r"permitAll\(\)", text)))
            if re.search(r"\.(authenticated|fullyAuthenticated)\(\)", text):
                facts.add("control", DET, _ev(sf, ln), file=sf.path, control_kind="authn", name="Spring Security filter chain", scope="service", conditional=cond_chain or bool(re.search(r"permitAll\(\)", text)))
    for m in () if off_chain else re.finditer(r"csrf\(\)\s*\.disable\(\)|\.csrf\(\s*\w+\s*->\s*\w+\.disable\(\)\s*\)|csrf\(AbstractHttpConfigurer::disable\)", text):
        facts.add("weakness", DET, _ev(sf, sf.line_of_offset(m.start())), file=sf.path, weakness_kind="csrf_disabled", name="Spring Security CSRF protection disabled")
    # ---- controllers: annotation blocks before a class or a method
    classes = sorted((info["start"], info["end"], cls) for (f, cls), info in C.classes.items() if f == sf.path)
    class_prefix, class_controls, model_attrs, handlers, clients = {}, {}, {}, [], {}
    jaxrs = "ws.rs" in text
    i = 0
    while i < len(lines):
        if not lines[i].lstrip().startswith("@"):
            i += 1; continue
        top = i
        block = []
        depth = 0
        inline = None
        while i < len(lines) and (lines[i].lstrip().startswith("@") or depth > 0 or not lines[i].strip()):
            if depth == 0 and lines[i].lstrip().startswith("@"):
                rest = _strip_annotations(lines[i])
                if re.search(r"\b(class|interface|record|enum)\b|\w\s*\(", rest):     # @GetMapping("/x") public String x() { on one line
                    block.append(lines[i][:len(lines[i]) - len(rest.lstrip())] if lines[i].endswith(rest.lstrip()) else lines[i])
                    inline = rest
                    break
            block.append(lines[i]); depth += lines[i].count("(") - lines[i].count(")"); i += 1
        if i >= len(lines):
            break
        btxt = "\n".join(block)
        decl = inline if inline is not None else lines[i]
        j = i
        while j + 1 < len(lines) and "{" not in decl and ";" not in decl and j - i < 6:
            j += 1; decl += " " + lines[j].strip()
        line_no = top + 1
        cm = re.search(r"\b(?:class|interface|record)\s+(\w+)", decl)
        if cm and not re.search(r"\w+\s*\(", decl.split(cm.group(0))[0]):
            cls = cm.group(1)
            mm = MAPPING_RX.search(btxt)
            if mm and mm.group(1) == "Request":
                class_prefix[cls] = _paths(mm.group(2))[0]
            elif jaxrs and JAXRS_PATH_RX.search(btxt):
                class_prefix[cls] = JAXRS_PATH_RX.search(btxt).group(1)
            ap = re.search(r"@ApplicationPath\(\s*(?:value\s*=\s*)?\"([^\"]*)\"", btxt)
            if ap:
                facts.add("global_prefix", DET, _ev(sf, line_no), file=sf.path, prefix=ap.group(1))
            controller = re.search(r"@(Rest)?Controller\b", btxt)
            fc = CLIENT_ANN_RX.search(btxt)
            if fc and (fc.group(1) == "FeignClient" or (cm.group(0).startswith("interface") and not controller)):
                clients[cls] = (fc.group(1), fc.group(2) or "", line_no)    # an outbound client, not a served route
                class_prefix.pop(cls, None)
            elif controller or mm:
                class_prefix.setdefault(cls, "")
            ctl, _opened = _security(btxt, families=repo.sec_families(text))
            for kind, name, fam in ctl:
                if name != "@RateLimiter":
                    class_controls.setdefault(cls, []).append((kind, name, line_no, fam))
            i += 1
            continue
        sm = re.search(r"\b(\w+)\s*\(", _strip_annotations(decl))
        cls = next((c for s, e, c in sorted(classes, key=lambda x: x[1] - x[0]) if s <= i + 1 <= e), None)
        if sm and cls:
            method = sm.group(1)
            params = decl[decl.index("("):] if "(" in decl else ""
            pvars = re.findall(r"@PathVariable\(\s*(?:name\s*=\s*|value\s*=\s*)?\"(\w+)\"", params) + re.findall(r"@PathVariable\s+(?:final\s+)?[\w<>.]+\s+(\w+)", params)
            if "@ModelAttribute" in btxt:
                required = [v for v in pvars if not re.search(r"@PathVariable\([^)]*\"" + v + r"\"[^)]*required\s*=\s*false", params)]
                model_attrs.setdefault(cls, []).append((method, pvars, required, i + 1))
            mappings = []
            for mm in MAPPING_RX.finditer(btxt):
                verb = mm.group(1).upper()
                if verb == "REQUEST":
                    verbs = re.findall(r"RequestMethod\.(\w+)", mm.group(2) or "") or \
                        re.findall(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b", (re.search(r"\bmethod\s*=\s*(\{[^}]*\}|\w+)", mm.group(2) or "") or [""])[0]) or ["ANY"]
                else:
                    verbs = [verb]
                mappings.append((verbs, _paths(mm.group(2))))
            jverbs = JAXRS_VERB_RX.findall(btxt) if jaxrs and not mappings else []
            if jverbs:
                pm = JAXRS_PATH_RX.search(btxt)
                mappings.append((sorted(set(jverbs), key=jverbs.index), [pm.group(1) if pm else ""]))
            for verbs, paths in mappings:
                sec, opened = _security(btxt, skip=(), families=repo.sec_families(text))
                ctl = [(k, nm) for k, nm, _f in sec]
                if "@Valid" in params or "@Validated" in params:
                    ctl.append(("input_validation", "@Valid"))
                payload = re.findall(r"@(?:RequestBody|Valid|ModelAttribute)\s+(?:final\s+)?([A-Z]\w*)", params)
                if jverbs and not payload:
                    payload = [t for t in re.findall(r"(?:\(|,)\s*(?:final\s+)?([A-Z]\w*)\s+\w+\s*(?=[,)])", params) if t in repo.entities][:1]
                handlers.append((cls, method, verbs, paths, ctl, line_no, i + 1, payload, opened))
            lm = re.search(r"@(KafkaListener|RabbitListener|JmsListener|SqsListener)\(([^)]*)\)", btxt)
            if lm:
                topic = re.search(r"\"([^\"]+)\"", lm.group(2))
                facts.add("entry_point", DET, _ev(sf, line_no, i + 1), file=sf.path, protocol={"Kafka": "kafka", "Rabbit": "amqp", "Jms": "amqp", "Sqs": "sqs"}[lm.group(1).replace("Listener", "")], method="CONSUME",
                          path=topic.group(1) if topic else method, router="<listeners>", handler_file=sf.path, handler_symbol=f"{cls}.{method}")
        i += 1
    for cls in sorted(class_prefix):
        info = C.classes.get((sf.path, cls))
        facts.add("router", DET, _ev(sf, info["start"] if info else 1), file=sf.path, local=cls, own_prefix=class_prefix[cls], root=True)
        for kind, name, ln, _fam in class_controls.get(cls, []):
            facts.add("control", DET, _ev(sf, ln), file=sf.path, control_kind=kind, name=name, scope="router", router=cls, ordered=False)
    for cls, (ann, args, ln) in sorted(clients.items()):
        _client(sf, facts, cls, ann, args, ln, [h for h in handlers if h[0] == cls])
    for cls, method, verbs, paths, ctl, line_no, sig_line, payload, opened in handlers:
        if cls in clients:
            continue
        own_ctl = [(k, n, ln, fam, sf.path) for k, n, ln, fam in class_controls.get(cls, [])]
        targets = _implementations(idx, repo, cls, method, ctl, opened, class_prefix.get(cls, ""), own_ctl) if (sf.path, cls) in repo.ifaces else []
        if not targets:
            if cls not in class_prefix:
                facts.add("router", DET, _ev(sf, line_no), file=sf.path, local=cls, own_prefix="", root=True); class_prefix[cls] = ""
            targets = [(sf.path, cls, "", ctl, opened, own_ctl)]
        for rfile, rcls, iprefix, tctl, topened, cctl in targets:
            cids = [facts.add("control", DET, _ev(sf, line_no), file=sf.path, control_kind=k, name=nm, scope="route") for k, nm in tctl]
            router = _router_for(idx, repo, facts, rfile, rcls, topened, cctl)
            extra = {"router_file": rfile} if rfile != sf.path else {}
            for path in paths:
                path = (iprefix.rstrip("/") + "/" + path.lstrip("/")) if iprefix else path
                for verb in verbs:
                    facts.add("entry_point", DET, _ev(sf, line_no, sig_line), file=sf.path, protocol="http", method=verb, path=path, router=router, route_controls=cids,
                              handler_file=rfile, handler_symbol=f"{rcls}.{method}", payload_types=payload, **extra)
        for path in paths:
            full = class_prefix.get(cls, "").rstrip("/") + "/" + path.lstrip("/")
            # @ModelAttribute methods run before every handler of the controller whose path binds their variables
            for ma, pvars, required, ma_line in model_attrs.get(cls, []):
                if not pvars or all(("{" + v + "}") in full or re.search(r"\{" + v + r"[:}]", full) for v in required) and any(("{" + v) in full for v in pvars):
                    facts.add("call_edge", DET, _ev(sf, sig_line), file=sf.path, line=sig_line, target_file=sf.path, target_symbol=f"{cls}.{ma}")
    if "RouterFunction" in text:
        _functional_routes(idx, sf, facts)
    # ---- gRPC, listeners
    for m in re.finditer(r"\.addService\(\s*(?:new\s+)?(\w+)", text):
        impl = sorted((f, c) for (f, c) in getattr(idx, "classes", None).classes if c == m.group(1) and idx.files[f].lang == "java") if getattr(idx, "classes", None) else []
        scope = dict(handler_scope="class", handler_file=impl[0][0], handler_class=impl[0][1]) if impl else dict(handler_scope="package")
        facts.add("entry_point", DET, _ev(sf, sf.line_of_offset(m.start())), file=sf.path, protocol="grpc", method="grpc",
                  path=grpc_service_name(m.group(1)) if "ealth" not in m.group(1) else "Health", router="<grpc>", **scope)
    m = re.search(r"ServerBuilder\s*\.forPort\(\s*(\w+)", text.replace("\n", " "))
    if m:
        facts.add("listener", DET, _ev(sf, sf.line_of_offset(text.index("forPort"))), file=sf.path, port=m.group(1)[:40], tls="useTransportSecurity" in text)
        facts.add("app", DET, _ev(sf, sf.line_of_offset(text.index("forPort"))), file=sf.path, framework="grpc-java")
    # ---- line-level: data access through typed fields, outbound, secrets
    for i, l in enumerate(lines, 1):
        s = l.strip()
        if s.startswith(("//", "*", "import ")):
            continue
        for m in re.finditer(r"@Value\(\s*\"\$\{([\w.-]+)", l):          # field, setter or constructor-parameter injection
            if is_secret_name(m.group(1).replace(".", "_").replace("-", "_")):
                facts.add("config_value", DET, _ev(sf, i), file=sf.path, name=m.group(1), data_class="secret")
        if s.startswith("@"):
            continue
        cls = C.class_at(sf.path, i)
        for m in re.finditer(r"(?:this\.)?\b(\w+)\s*\.\s*(\w+)\s*\(", l):
            recv, meth = m.group(1), m.group(2)
            ft = C.field_type(sf.path, cls, recv) if cls else None
            if not ft:
                continue
            ftype = repo.domain.get(ft[0], ft[0])      # a domain interface served by a Spring Data repository proxy
            if ftype in repo.repos:
                ent = repo.repos[ftype]
                for ff, fc in repo.fragments.get(ftype, ()):     # a custom implementation of the method runs instead
                    finfo = C.classes.get((ff, fc))
                    fsf = idx.files.get(ff)
                    if finfo and fsf and re.search(r"[\w>\]]\s+" + re.escape(meth) + r"\s*\(", "\n".join(fsf.lines[finfo["start"]:finfo["end"]])):
                        facts.add("call_edge", DET, _ev(sf, i), file=sf.path, line=i, target_file=ff, target_symbol=f"{fc}.{meth}")
                op = repo.repo_ops.get((ftype, meth)) or ("read" if re.match(r"(find|get|read|query|count|exists|search|stream|load|fetch)", meth) else "write")
                tech = "mongodb" if repo.entities.get(ent, (0, 0, 0, 0, "sql"))[4] == "mongodb" else repo.tech
                facts.add("store_access", DET, _ev(sf, i), file=sf.path, technology=tech, operation=op, logical_name=repo.table(ent), method=meth)
                # a count or existence query returns no entity, so nothing is fetched along with it
                for rt in (() if re.match(r"(count|exists)", meth) else repo.related(ent, op == "write")):
                    facts.add("store_access", DET, _ev(sf, i), file=sf.path, technology=tech, operation=op, logical_name=rt, method=meth, via="jpa_relation")
            elif ftype in repo.mappers:
                op, table = repo.mappers[ftype].get(meth) or (("read" if re.match(r"(find|get|select|count|exists|list|query|load|search)", meth) else "write"), None)
                facts.add("store_access", DET, _ev(sf, i), file=sf.path, technology=repo.tech, operation=op, logical_name=table, method=meth, package="mybatis")
                for jt in repo.mapper_joins.get(ftype, {}).get(meth, ()):
                    facts.add("store_access", DET, _ev(sf, i), file=sf.path, technology=repo.tech, operation="read", logical_name=jt, method=meth, package="mybatis")
                if table is None:
                    facts.add("unresolved", DET, _ev(sf, i), file=sf.path, detail=f"MyBatis mapper method {ftype}.{meth} has no SQL in an annotation or XML mapper; its table is unknown")
            elif ftype in ("JdbcTemplate", "NamedParameterJdbcTemplate", "JdbcClient"):
                sm = re.search(r"\"([^\"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^\"]*)\"", l + " " + (lines[i] if i < len(lines) else ""), re.I)
                if sm:
                    facts.add("store_access", DET, _ev(sf, i), file=sf.path, technology=repo.tech, operation=sql_operation(sm.group(1)), logical_name=sql_table(sm.group(1)), method=meth)
            elif ftype in ("EntityManager", "Session") and meth in ("persist", "merge", "remove", "find", "createQuery", "createNativeQuery", "getReference", "save", "delete", "get"):
                op = "write" if meth in ("persist", "merge", "remove", "save", "delete") else "read"
                rest = l[m.end() - 1:]
                if meth in ("createQuery", "createNativeQuery"):
                    # the query string decides: native SQL names a table, JPQL / HQL an entity class
                    lit = re.match(r"\(\s*\"((?:[^\"\\]|\\.)*)\"", rest + " " + (lines[i].strip() if i < len(lines) and rest.strip() == "(" else ""))
                    ent = None
                    if lit and sql_table(lit.group(1)):
                        op, name = sql_operation(lit.group(1)), sql_table(lit.group(1))
                        ent = name if (meth == "createQuery" or name in repo.entities) and name in repo.entities else None
                        name = repo.table(name) if meth == "createQuery" or name in repo.entities else name
                    else:
                        em = re.search(r"\b([A-Z]\w*)\.class", l) or re.search(r"(?:FROM|from)\s+([A-Z]\w*)", l)
                        name = repo.table(em.group(1)) if em else None
                    facts.add("store_access", DET, _ev(sf, i), file=sf.path, technology=repo.tech, operation=op, logical_name=name, method=meth)
                    # a JPQL select of an entity loads its EAGER relations with it (a bulk update or delete loads nothing)
                    for rt in (repo.related(ent, False) if ent and op == "read" and meth == "createQuery" and re.match(r"\s*select\s+\w+\s+from\b", lit.group(1), re.I) else ()):
                        facts.add("store_access", DET, _ev(sf, i), file=sf.path, technology=repo.tech, operation="read", logical_name=rt, method=meth, via="jpa_relation")
                    continue
                em = re.search(r"\b([A-Z]\w*)\.class", rest)
                ent = em.group(1) if em else None
                if not em:
                    args = _call_args(rest)
                    am = re.match(r"\(\s*(\w+)\s*[,)]", rest)
                    # em.persist(new Pet(..)) / em.merge((Pet) x): the constructed or cast type
                    tm = re.match(r"\s*(?:new\s+([A-Z]\w*)\s*[(<]|\(\s*([A-Z]\w*)\s*\)\s*[\w(])", args)
                    ent = (tm.group(1) or tm.group(2)) if tm and (tm.group(1) or tm.group(2)) in repo.entities else None
                    # em.persist(item): the argument's declared entity type; for an expression argument
                    # (em.remove(em.contains(x) ? x : em.merge(x))) the first identifier declared as an entity
                    names = [] if ent else [am.group(1)] if am else re.findall(r"(?<![\w.\"])([a-z_]\w*)\b(?!\s*[(.])", re.sub(r"\bnew\b", " ", args))
                    ctx = "\n".join(lines[max(0, i - 40):i])
                    for nm_ in names:
                        decls = [d.group(1) for d in re.finditer(r"\b([A-Z]\w*)\s+" + re.escape(nm_) + r"\b", ctx)]
                        ent = next((d for d in reversed(decls) if d in repo.entities), None)
                        if ent:
                            break
                    if not ent and re.search(r"(?:\bthis\s*\.\s*)?\b" + re.escape(recv) + r"\s*\.\s*(?:persist|merge|remove|save|delete|update|saveOrUpdate)\s*\(", args):
                        continue           # the entity is unknown, and the nested write on the same EntityManager reports itself
                facts.add("store_access", DET, _ev(sf, i), file=sf.path, technology=repo.tech, operation=op,
                          logical_name=repo.table(ent) if ent else None, method=meth)
            elif ftype in ("RedisTemplate", "StringRedisTemplate", "Jedis", "ReactiveRedisTemplate"):
                facts.add("store_access", DET, _ev(sf, i), file=sf.path, technology="redis", operation="read" if re.match(r"(get|has|keys|range|members|opsFor)", meth) and "set" not in l.split(meth)[-1][:40] else "write", logical_name=None, method=meth)
            elif ftype in ("MongoTemplate", "ReactiveMongoTemplate"):
                em = re.search(r"\b([A-Z]\w*)\.class", l)
                facts.add("store_access", DET, _ev(sf, i), file=sf.path, technology="mongodb", operation="read" if re.match(r"(find|count|exists|aggregate|query)", meth) else "write", logical_name=repo.table(em.group(1)) if em else None, method=meth)
            elif ftype in ("KafkaTemplate", "RabbitTemplate", "AmqpTemplate") and re.match(r"(send|convertAndSend|publish)", meth):
                tm = re.search(r"\(\s*\"([^\"]+)\"", l[m.end() - 1:])
                facts.add("store_access", DET, _ev(sf, i), file=sf.path, technology="kafka" if ftype == "KafkaTemplate" else "rabbitmq", operation="write", logical_name=tm.group(1) if tm else None, method=meth)
            elif ftype in ("RestTemplate", "WebClient", "RestClient", "HttpClient") and re.match(r"(get|post|put|delete|exchange|patch|send|uri|retrieve)", meth, re.I):
                um = re.search(r"\"(https?://[^\"]+)\"", l)
                host, scheme = host_of_url(um.group(1)) if um else (None, None)
                facts.add("outbound_call", DET, _ev(sf, i), file=sf.path, protocol=scheme or "unknown", operation=meth, sdk_service=None, host=host or "variable:" + ftype, entity_kind="system", package=ftype)
                if scheme == "http" and host and not is_local(host):
                    facts.add("weakness", DET, _ev(sf, i), file=sf.path, weakness_kind="unencrypted_transport", name=f"plain http:// to {host}")
        m = re.search(r"ManagedChannelBuilder\.(?:forAddress\(\s*([^,]+),|forTarget\(\s*([^)]+)\))", l)
        if m:
            arg = (m.group(1) or m.group(2) or "").strip()
            host = arg.strip('"').split(":")[0] if arg.startswith('"') else None
            if host is None:
                getenv = r"System\.getenv(?:\(\s*|\(\s*\)\s*\.getOrDefault\(\s*)\"([A-Z0-9_]+"
                env = (re.match(r"^\w+$", arg) and re.search(r"\b(?:String\s+)?" + re.escape(arg) + r"\s*=\s*(?:Objects\.requireNonNullElse\(\s*)?" + getenv + r")\"", text)) or \
                    re.search(getenv + r"(?:_ADDR|_HOST|_URL|_ENDPOINT|_TARGET))\"", text)
                host = ("env:" + env.group(1)) if env else "variable:" + arg[:30]
                # the address is a variable whose only value in this file defaults to the local machine (a test client's main);
                # the fallback of a configuration lookup, getOrDefault("X_HOST", "localhost") or getProperty(.., "localhost"), is not that
                lm = re.match(r"^\w+$", arg) and re.search(r"\bString\s+" + re.escape(arg) + r"\s*=([^;]*)\"(localhost|127\.0\.0\.1)\"", text)
                if not env and lm and not re.search(r"getenv|getProperty|getOrDefault|\.get\w*\(\s*\"", lm.group(1)):
                    host = "localhost"
            if not is_local(host):
                facts.add("outbound_call", DET, _ev(sf, i), file=sf.path, protocol="grpc", operation="grpc channel", sdk_service=None, host=host, entity_kind="system", package="grpc", insecure=".usePlaintext()" in text)
        if ".usePlaintext()" in l:
            facts.add("weakness", DET, _ev(sf, i), file=sf.path, weakness_kind="unencrypted_transport", name="gRPC channel usePlaintext()")
        for m in re.finditer(r"System\.getenv\(\s*\"([A-Z0-9_]+)\"", l):
            if is_secret_name(m.group(1)):
                facts.add("config_value", DET, _ev(sf, i), file=sf.path, name=m.group(1), data_class="secret")
        m = re.search(r"\b(?:static\s+)?(?:final\s+)?String\s+(\w*(?:PASSWORD|SECRET|API_KEY|TOKEN|PRIVATE_KEY)\w*)\s*=\s*\"([^\"]+)\"", l, re.I)
        if m and looks_like_secret_literal(m.group(2)):
            facts.add("weakness", DET, _ev(sf, i), file=sf.path, weakness_kind="plaintext_credentials", name=f"hard-coded {m.group(1)}")
