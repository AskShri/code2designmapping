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


def _security(text, skip=("RateLimiter",)):
    """-> ([(kind, name, family)], {families opened}) for the security annotations in `text`."""
    ctl, opened = [], set()
    for a in SEC_ANN_RX.finditer(text):
        name = a.group(1)
        if name in skip:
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
    props = {}
    for name in ("application.properties", "application.yml", "application.yaml"):
        t = _read_rel(idx, mod + "src/main/resources/" + name)
        if t:
            props.update({k: v for k, v in _spring_props(t, not name.endswith(".properties")).items() if k not in props})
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
        sec, op2 = _security(_method_ann(sf2, info, method), skip=())
        csec, _ = _security(ann2)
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
    if "org.springframework.security" in text and re.search(r"(authorizeHttpRequests|authorizeRequests|authorizeExchange)", text):
        ln = sf.line_of_offset(re.search(r"(authorizeHttpRequests|authorizeRequests|authorizeExchange)", text).start())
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
                              name=f"Spring Security {verdict}({', '.join(p for _m, p in routes)})"[:60], routes=routes, except_routes=list(earlier))
                earlier += routes
        elif re.search(r"\.authenticated\(\)|hasRole|hasAuthority|hasAnyRole", text):
            # rules the matcher parser could not read: role checks are authorization, authenticated() is authentication
            if re.search(r"hasRole|hasAnyRole|hasAuthority|hasAnyAuthority", text):
                facts.add("control", DET, _ev(sf, ln), file=sf.path, control_kind="authz", name="Spring Security filter chain (roles)", scope="service", conditional=bool(re.search(r"permitAll\(\)", text)))
            if re.search(r"\.(authenticated|fullyAuthenticated)\(\)", text):
                facts.add("control", DET, _ev(sf, ln), file=sf.path, control_kind="authn", name="Spring Security filter chain", scope="service", conditional=bool(re.search(r"permitAll\(\)", text)))
    for m in re.finditer(r"csrf\(\)\s*\.disable\(\)|\.csrf\(\s*\w+\s*->\s*\w+\.disable\(\)\s*\)|csrf\(AbstractHttpConfigurer::disable\)", text):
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
            ctl, _opened = _security(btxt)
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
                sec, opened = _security(btxt, skip=())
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
            ftype = ft[0]
            if ftype in repo.repos:
                ent = repo.repos[ftype]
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
                em = re.search(r"\b([A-Z]\w*)\.class", l) or re.search(r"(?:FROM|from)\s+([A-Z]\w*)", l)
                ent = em.group(1) if em else None
                am = None if em else re.match(r"\(\s*(\w+)\s*[,)]", l[m.end() - 1:])
                if am:          # em.persist(item): the argument's declared entity type
                    decls = [d.group(1) for d in re.finditer(r"\b([A-Z]\w*)\s+" + re.escape(am.group(1)) + r"\b", "\n".join(lines[max(0, i - 40):i]))]
                    ent = next((d for d in reversed(decls) if d in repo.entities), None)
                facts.add("store_access", DET, _ev(sf, i), file=sf.path, technology=repo.tech, operation="write" if meth in ("persist", "merge", "remove", "save", "delete") else "read",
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
