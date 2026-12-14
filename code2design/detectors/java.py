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
        self.file_chains = {}  # file -> its Spring Security filter chains (see _filter_chains)
        self.mapper_fqn = {}   # fully qualified mapper interface name -> simple name
        self.rel_fields = {}   # entity class -> {relation field: [related entity, "table:join"]}
        self.repo_joins = {}   # (repository type, method) -> [tables a JPQL join / @EntityGraph loads with the entity]
        self.repo_defaults = {}  # repository type -> {default method name} (interface methods with a body)
        queries = []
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
                    self.rel_fields.setdefault(cls, {})[rm.group(5)] = [target] + (["table:" + jt.group(1)] if jt else [])
                    if not eager:        # loaded when the getter is first called on a managed entity
                        self.lazy.setdefault(cls, {})[rm.group(5)] = [target] + (["table:" + jt.group(1)] if jt else [])
            g = C.base_generic(f, cls, REPO_BASES)
            if g:
                self.repos[cls] = g
                body = "\n".join(sf.lines[_decl_line(sf.lines, info, cls):info["end"]])
                self.repo_defaults[cls] = {d.group(1) for d in re.finditer(r"^\s*(?:public\s+)?default\s+[\w<>\[\],.?\s]+?\s(\w+)\s*\(", body, re.M)}
                for meth, ann, _top, _sig in _annotated_methods(sf.lines, _decl_line(sf.lines, info, cls) + 1, info["end"]):
                    q = re.search(r"@Query\s*\(\s*(?:value\s*=\s*)?\"((?:[^\"\\]|\\.)*)\"", ann)
                    eg = re.search(r"@EntityGraph\s*\(((?:[^()]|\([^()]*\))*)\)", ann)
                    paths = re.findall(r"\"([\w.]+)\"", (re.search(r"attributePaths\s*=\s*(\{[^}]*\}|\"[^\"]*\")", eg.group(1)) or [None, ""])[1]) if eg else []
                    if q or paths:
                        queries.append((cls, meth, g, q.group(1) if q else "", paths))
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
        for cls, meth, ent, q, paths in queries:
            joins = self.jpql_joins(q) + [t for p in paths for t in self.path_tables(ent, p)]
            if joins and self.repo_ops.get((cls, meth)) != "write":
                self.repo_joins[(cls, meth)] = list(dict.fromkeys(joins))
        if self.mappers:
            self._mapper_xml()
        self.tech = self._engine()
        self._spring_beans(idx)

    def sec_families(self, text):
        """Method-security families enforced for a class in this file: JAX-RS containers enforce @RolesAllowed
        themselves, so a resource file keeps every family."""
        return None if "ws.rs" in text else self.method_sec

    def sec_cond(self, name, text):
        """{"conditional": True} for a method-security annotation whose enablement is conditional (see _spring_beans)."""
        return {"conditional": True} if "ws.rs" not in text and SEC_FAMILY.get(name.lstrip("@")) in self.method_sec_cond else {}

    def config(self, path):
        """The configurations ([_ModuleConfig]) a bean declared in this source file is registered under: those of its
        own module when that is a Spring Boot application (or has application.* resources), else those of every
        application module of the repository -- a library module's beans load in the applications that use it."""
        mod = path.split("src/main/")[0] if "src/main/" in path else ""
        if mod in self.app_mods or not self.app_mods:
            mods = [mod] if mod in self.app_mods or self._app_files(mod) else [None]
        else:
            # a library module: its beans run in each application. The application's classpath resource of the same
            # name comes first and shadows the library's file; where the library has a file the application lacks,
            # either may be in force, so both configurations are kept (a verdict they disagree on stays undecided)
            mods, lib = [], self._app_files(mod)
            for a in self.app_mods:
                mods += [a] + ([mod] if lib - self._app_files(a) else [])
            mods = list(dict.fromkeys(mods))
        for m in mods:
            if m not in self._cfg:
                self._cfg[m] = _ModuleConfig(self.idx, m)
        return [self._cfg[m] for m in mods]

    def _app_files(self, mod):
        """The Spring Boot configuration files (application*.properties / .yml / .yaml, classpath root and config/) of
        a module, as classpath resource names."""
        out = set()
        for sub in ("", "config/"):
            try:
                names = os.listdir(os.path.join(self.idx.root, f"{mod}src/main/resources/{sub}"))
            except OSError:
                continue
            out |= {sub + n for n in names if re.fullmatch(r"application(?:-[\w\-]+)?\.(?:properties|ya?ml)", n)}
        return out

    def holds(self, path, ann):
        """True / False / None for the registration conditions in an annotation block of a class or @Bean method."""
        if "@Profile" not in ann and "@ConditionalOnProperty" not in ann:
            return True
        return _conditions_hold(ann, self.config(path), self.consts)

    def is_bean(self, path, cls):
        """Whether the container creates the class (so the framework calls its methods): a stereotype annotation
        (@Component and the annotations meta-annotated with it), an @Import of it, a `new Cls(..)` / `Cls::new` in a
        file that declares @Bean methods, or an auto-configuration listing."""
        if "_bean_sets" not in self.__dict__:
            stereo = {"Component", "Service", "Repository", "Controller", "RestController", "Configuration", "ControllerAdvice",
                      "RestControllerAdvice", "Named", "ManagedBean", "SpringBootApplication", "AutoConfiguration", "Endpoint", "WebEndpoint"}
            for sf in self.files:                 # custom stereotypes: @interface X annotated with a stereotype
                for m in re.finditer(r"((?:@[\w.]+(?:\([^)]*\))?\s*)+)(?:public\s+)?@interface\s+(\w+)", sf.text):
                    if {a.split(".")[-1] for a in re.findall(r"@([\w.]+)", m.group(1))} & stereo:
                        stereo.add(m.group(2))
            made = set()
            for sf in self.files:
                if "@Bean" in sf.text:
                    made |= set(re.findall(r"\bnew\s+(\w+)\s*(?:<[^()]*>)?\s*\(", sf.text)) | set(re.findall(r"\b(\w+)::new\b", sf.text))
                for m in re.finditer(r"@Import\s*\(([^)]*)\)", sf.text):
                    made |= set(re.findall(r"(\w+)\.class", m.group(1)))
            for mod in {sf.path.split("src/main/")[0] for sf in self.files if "src/main/" in sf.path}:
                for rel in ("META-INF/spring.factories", "META-INF/spring/org.springframework.boot.autoconfigure.AutoConfiguration.imports"):
                    try:
                        with open(os.path.join(self.idx.root, f"{mod}src/main/resources/{rel}"), encoding="utf-8", errors="replace") as fh:
                            made |= set(re.findall(r"\.(\w+)\s*(?:,|\\|$)", fh.read(), re.M))
                    except OSError:
                        pass
            self._bean_sets = (stereo, made)
        stereo, made = self._bean_sets
        if (path, cls) in self.inactive:
            return False
        if {a.split(".")[-1] for a in re.findall(r"@([\w.]+)", self.class_ann.get((path, cls), ""))} & stereo or cls in made:
            return True
        # an abstract base: its methods run on the beans of its subclasses
        return any(k != (path, cls) and self.is_bean(*k) for k in self.idx.classes.impls.get(cls, ()) if k not in self.ifaces)

    def _spring_beans(self, idx):
        """Bean registration conditions (@Profile, @ConditionalOnProperty), method-security enablement and
        Spring Data repositories behind domain interfaces."""
        C = idx.classes
        self._cfg = {}
        self._path_gaps = set()
        self.app_mods = sorted({sf.path.split("src/main/")[0] if "src/main/" in sf.path else "" for sf in self.files
                                if "@SpringBootApplication" in sf.text and not re.search(r"(?:^|/)src/(?:test|it|integrationTest)\w*/", sf.path)})
        # String constants, for annotations that name a profile through one: @Profile(AppProfiles.PROD)
        self.consts, bare = {}, {}
        for sf in self.files:
            if "String" not in sf.text:
                continue
            for cm in re.finditer(r"\b(?:static\s+final|final\s+static)\s+String\s+(\w+)\s*=\s*\"([^\"]*)\"\s*;", sf.text):
                cls = C.class_at(sf.path, sf.line_of_offset(cm.start()))
                self.consts.setdefault(f"{cls}.{cm.group(1)}", cm.group(2))
                bare.setdefault(cm.group(1), set()).add(cm.group(2))
            for cm in re.finditer(r"^\s*String\s+(\w+)\s*=\s*\"([^\"]*)\"\s*;", sf.text, re.M):    # an interface constant
                cls = C.class_at(sf.path, sf.line_of_offset(cm.start() + len(cm.group(0)) - 1))
                if (sf.path, cls) in self.ifaces:
                    self.consts.setdefault(f"{cls}.{cm.group(1)}", cm.group(2))
                    bare.setdefault(cm.group(1), set()).add(cm.group(2))
        for n, vals in bare.items():
            if len(vals) == 1:
                self.consts.setdefault(n, next(iter(vals)))
        self.inactive = set()      # (file, cls) whose @Profile / @ConditionalOnProperty is false: never a bean
        self.uncertain = set()     # (file, cls) whose condition cannot be decided from the files
        for key, ann in self.class_ann.items():
            if "@Profile" not in ann and "@ConditionalOnProperty" not in ann:
                continue
            ok = self.holds(key[0], ann)
            (self.inactive if ok is False else self.uncertain if ok is None else set()).add(key)
        if self.inactive:          # an inactive bean neither serves routes nor runs behind an interface
            for k, lst in C.impls.items():
                C.impls[k] = [x for x in lst if x not in self.inactive]
        # @PreAuthorize/@PostAuthorize need prePostEnabled, @Secured securedEnabled, @RolesAllowed jsr250Enabled on an
        # @Enable(Global|Reactive)MethodSecurity of an active configuration (None: no such annotation in the sources)
        self.method_sec = None
        sure, maybe = set(), set()  # families enabled by a configuration that is surely / only possibly registered
        for key, ann in sorted(self.class_ann.items()):
            for m in re.finditer(r"@Enable(Global|Reactive)?MethodSecurity\b(?:\s*\(((?:[^()]|\([^()]*\))*)\))?", ann):
                self.method_sec = self.method_sec if self.method_sec is not None else set()
                if key in self.inactive:
                    continue
                args = m.group(2) or ""
                flag = lambda n, dflt: (re.search(n + r"\s*=\s*(true|false)", args) or [None, dflt])[1] == "true"
                fams = {f for f, on in (("prepost", flag("prePostEnabled", "false" if m.group(1) == "Global" else "true")),
                                        ("secured", flag("securedEnabled", "false")), ("jsr250", flag("jsr250Enabled", "false"))) if on}
                self.method_sec |= fams
                (maybe if key in self.uncertain else sure).update(fams)
        # a family only a conditionally registered configuration enables: its annotations are conditional controls
        self.method_sec_cond = maybe - sure
        # @EnableScheduling on a registered configuration: "sure", "conditional" (only on an undecided one), or None
        sched = [k for k, ann in self.class_ann.items() if re.search(r"@EnableScheduling\b", ann) and k not in self.inactive]
        self.scheduling = None if not sched else "sure" if any(k not in self.uncertain for k in sched) else "conditional"
        # Spring Data: `interface SpringDataX extends X, Repository<T, ID>` is the bean behind the domain interface X
        self.domain = {}           # domain interface -> [(Spring Data repository interface, type argument of the domain interface)]
        self.fragments = {}        # Spring Data repository interface -> [(file, class)] custom implementations
        names = {c: (f, c) for (f, c) in self.ifaces}
        bycls = {}
        for (f, c) in C.classes:
            bycls.setdefault(c, []).append((f, c))
        for (f, cls), info in sorted(C.classes.items()):
            if cls not in self.repos or (f, cls) in self.inactive:
                continue
            bases = [b for b, _g in info.get("bases", ()) if b not in REPO_BASES]
            for b, g in info.get("bases", ()):
                if b not in REPO_BASES and b in names and b not in self.repos:
                    self.domain.setdefault(b, []).append((cls, g))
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

    def path_tables(self, entity, path):
        """Tables an association path of `entity` (`labels`, `bankAccount.user`) loads: each relation's join table and
        target entity table, with the EAGER relations of the targets."""
        out, cur = [], entity
        for field in path.split("."):
            targets = self.rel_fields.get(cur, {}).get(field)
            if not targets:
                break
            cur = None
            for t in targets:
                if t.startswith("table:"):
                    out.append(t[6:])
                elif t in self.entities:
                    out += [self.entities[t][0]] + self.related(t, False)
                    cur = t
            if cur is None:
                break
        return out

    def jpql_joins(self, q):
        """Tables a JPQL query loads through `join [fetch] alias.field [alias2]` of the entities it selects from."""
        kw = {"where", "left", "right", "inner", "outer", "join", "fetch", "order", "group", "on", "with", "and", "or", "having"}
        aliases = {m.group(2): m.group(1) for m in re.finditer(r"\bfrom\s+(\w+)\s+(?:as\s+)?(\w+)", q or "", re.I)
                   if m.group(1) in self.entities and m.group(2).lower() not in kw}
        out = []
        for m in re.finditer(r"\bjoin\s+(?:fetch\s+)?(\w+)\.(\w+)(?:\s+(?:as\s+)?(\w+))?", q or "", re.I):
            ent = aliases.get(m.group(1))
            if not ent:
                continue
            out += self.path_tables(ent, m.group(2))
            tgt = [t for t in self.rel_fields.get(ent, {}).get(m.group(2), ()) if t in self.entities]
            if tgt and m.group(3) and m.group(3).lower() not in kw:
                aliases[m.group(3)] = tgt[0]
        return out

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

    def repo_type(self, ft):
        """The Spring Data repository behind a field of type `ft` (type, type argument): the type itself, or the one
        repository that extends this domain interface -- with several, the one that extends it with the field's type
        argument (Store<Pet> -> the repository extending Store<Pet>); None when that does not single one out."""
        cands = self.domain.get(ft[0])
        if not cands:
            return ft[0]
        if ft[1] and all(c[1] for c in cands):
            cands = [c for c in cands if c[1] == ft[1]]
            if not cands:      # no Spring Data repository serves this type argument: a hand-written bean does
                return ft[0]
        elif any(c[1] for c in cands) and any(k not in self.ifaces and k not in self.inactive for k in self.idx.classes.impls.get(ft[0], ())):
            return None        # a raw field, and hand-written implementations beside the repository: not decided
        return cands[0][0] if len(cands) == 1 else None

    def path(self, facts, sf, line, p):
        """A mapping path with its property placeholders resolved as Spring does: ${key:default} is the value the
        module's files give the key, else the default. A placeholder with neither is left out of the path and
        reported, instead of becoming a literal segment."""
        if "${" not in p:
            return p

        def sub(m):
            key, dflt = m.group(1).strip(), m.group(2)
            vals = [v for c in self.config(sf.path) for props in c.scenarios[:1] for v in [props.get(key)] if v is not None and not _is_placeholder(v)]
            if vals:
                return str(vals[0])
            if dflt is not None:
                return dflt
            if (sf.path, key) not in self._path_gaps:
                self._path_gaps.add((sf.path, key))
                facts.add("unresolved", DET, _ev(sf, line), file=sf.path, detail=f"mapping path placeholder ${{{key}}} has no value in the application properties and no default; the path is reported without it")
            return ""
        return re.sub(r"\$\{([^:{}]+)(?::([^{}]*))?\}", sub, p)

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
    out, stack, lists = {}, [], set()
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
        li = None if m else re.match(r"^(\s*)-\s+([^:{}\[\]]+?)\s*$", line)
        if li and stack:          # a scalar item of a block list: the key's value is the comma-joined items
            key = ".".join(k for _, k in stack)
            if key in lists or key not in out:
                lists.add(key)
                out[key] = (out[key] + "," if key in out else "") + li.group(2).strip().strip("'\"")
            continue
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


def _is_placeholder(v):
    """A value the files do not decide: ${ENV_VAR}, ${x:default} (the environment can still override the default)
    or a Maven resource-filtering token @project.property@."""
    v = str(v or "")
    return "${" in v or bool(re.search(r"@[\w.\-]+@", v))


def _split_profiles(v):
    """Profile names of a spring.profiles.active / include value, or None when any of them is a placeholder."""
    v = str(v or "").strip().strip("'\"")
    if _is_placeholder(v) or v.startswith("$"):
        return None
    return [x for x in re.split(r"\s*,\s*", v.strip("[]")) if x]


def _gate_holds(gate, active):
    # "prod", "!prod", "prod & cloud", "prod | dev", "prod, dev"; with no active profile only "default" is
    act = set(active) or {"default"}
    one = lambda e: (e[1:].strip() not in act) if e.startswith("!") else (e in act)
    return any(all(one(x.strip().strip("()")) for x in alt.split("&") if x.strip())
               for alt in re.split(r"[|,]", str(gate).strip("[]")) if alt.strip())


def _config_docs(idx, mod, stem):
    """[(gate or None, props)]: one entry per document of each file (`---` in YAML, `#---` in properties) of the
    classpath root and then of classpath:/config/ (a default Spring Boot location that overrides the root); a
    document with spring.config.activate.on-profile (or the legacy spring.profiles key) applies only under that
    profile."""
    out = []
    for sub in ("", "config/"):
        for ext in ("properties", "yml", "yaml"):
            t = _read_rel(idx, f"{mod}src/main/resources/{sub}{stem}.{ext}")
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


def _props_under(idx, mod, base_docs, active):
    """The properties in force when exactly the profiles `active` are: ungated documents, then the gated ones
    that hold, then each application-{profile} file (later profiles win)."""
    props = {}
    for gate, d in base_docs:
        if gate is None:
            props.update(d)
    for gate, d in base_docs:
        if gate is not None and _gate_holds(gate, active):
            props.update(d)
    for p in dict.fromkeys(active):
        for gate, d in _config_docs(idx, mod, "application-" + p):
            if gate is None or _gate_holds(gate, active):
                props.update(d)
    return props


def _maven_filter_props(idx, mod):
    """Maven resource filtering of application files (the @name@ delimiter of spring-boot-starter-parent, or
    <filtering>true</filtering>): the property values a build substitutes -> [values of the default build (the
    <properties> with every activeByDefault profile's), then those of each other profile built with -P<id>]; [] when
    the module's build does not filter resources."""
    texts = [re.sub(r"<!--.*?-->", " ", t, flags=re.S) for t in (_read_rel(idx, d + "pom.xml") for d in dict.fromkeys([mod, ""])) if t]
    if not texts or not any(re.search(r"<filtering>\s*true\s*</filtering>|spring-boot-starter-parent", t) for t in texts):
        return []
    read = lambda block: dict([(m.group(1), m.group(2).strip()) for m in re.finditer(r"<([\w.\-]+)>([^<]*)</\1>", block)] +
                              [(m.group(1), "") for m in re.finditer(r"<([\w.\-]+)\s*/>", block)])
    base, profiles = {}, []
    for t in reversed(texts):         # the module's own pom overrides its parent's
        outer = re.sub(r"<profiles>.*?</profiles>", " ", t, flags=re.S)
        for pm in re.finditer(r"<properties>(.*?)</properties>", outer, re.S):
            base.update(read(pm.group(1)))
        for pm in re.finditer(r"<profile>(.*?)</profile>", t, re.S):
            props = read((re.search(r"<properties>(.*?)</properties>", pm.group(1), re.S) or [None, ""])[1])
            profiles.append((bool(re.search(r"<activeByDefault>\s*true", pm.group(1))), props))
    default = dict(base)
    for on, props in profiles:
        if on:
            default.update(props)
    return [default] + [dict(base, **props) for on, props in profiles if not on and props]


def _filtered(v, values):
    """A value with its Maven @name@ tokens replaced (and the ${x} references of the substituted text), or None when a
    token has no value in the build."""
    def val(name, depth=0):
        if name not in values or depth > 5:
            return None
        out = values[name]
        for ref in re.findall(r"\$\{([\w.\-]+)\}", out):
            sub = val(ref, depth + 1)
            if sub is None:
                return None
            out = out.replace("${" + ref + "}", sub)
        return out
    parts = []
    for k, piece in enumerate(re.split(r"@([\w.\-]+)@", str(v))):
        if k % 2:
            piece = val(piece)
            if piece is None:
                return None
        parts.append(piece)
    return "".join(parts)


def _file_profiles(base_docs, tokens=None):
    """Profiles the ungated documents activate: a list, or None when the files set none or only a placeholder. With
    `tokens` (the values of a Maven build that filters resources), @name@ tokens are replaced first."""
    props = {}
    for gate, d in base_docs:
        if gate is None:
            props.update(d)
    if "spring.profiles.active" not in props:
        return None
    sub = lambda v: _filtered(v, tokens) if tokens is not None and v is not None and re.search(r"@[\w.\-]+@", str(v)) else v
    av, iv = sub(props.get("spring.profiles.active")), sub(props.get("spring.profiles.include"))
    if av is None or (iv is None and props.get("spring.profiles.include") is not None):
        return None                   # a token the build gives no value: the profiles are not known
    act, inc = _split_profiles(av), _split_profiles(iv)
    return None if act is None or inc is None else list(dict.fromkeys(act + inc))


def _profile_groups(base_docs):
    """spring.profiles.group.<name> -> [member profiles] of the ungated documents (None: a member is a placeholder)."""
    props = {}
    for gate, d in base_docs:
        if gate is None:
            props.update(d)
    return {k[len("spring.profiles.group."):]: _split_profiles(v) for k, v in props.items() if k.startswith("spring.profiles.group.")}


def _expand_groups(profiles, groups):
    """The active profiles with the members of their profile groups added (transitively), as Spring Boot does; None
    when a group the profiles use cannot be read. With no active profile, the group of `default` applies."""
    if profiles is None:
        return None
    out = list(profiles) or (["default"] if "default" in groups else [])
    k = 0
    while k < len(out):
        g = groups.get(out[k], [])
        if g is None:
            return None
        out += [x for x in g if x not in out]
        k += 1
    return out


_CODE_PROFILE_RX = re.compile(r"\b(?:setAdditionalProfiles|addActiveProfile|setActiveProfiles|setDefaultProfiles)\s*\("
                              r"|\bSystem\.setProperty\s*\(\s*\"spring\.profiles\.(?:active|include)\"\s*,"
                              r"|\.profiles\s*\(")


def _code_profiles(idx, mod):
    """Profiles a module's main sources activate in code (SpringApplication.setAdditionalProfiles("p"),
    SpringApplicationBuilder.profiles("p"), environment.addActiveProfile / setActiveProfiles, System.setProperty(
    "spring.profiles.active", ..)): a list of profile lists, None for one that is not a literal."""
    out = []
    for sf in sorted(idx.files.values(), key=lambda f: f.path):
        if sf.lang != "java" or sf.is_test or not sf.path.startswith(f"{mod}src/main/") or "rofile" not in sf.text:
            continue
        for m in _CODE_PROFILE_RX.finditer(sf.text):
            if m.group(0).startswith(".profiles") and "SpringApplicationBuilder" not in sf.text:
                continue
            rest = sf.text[m.end():]
            args = rest.split(")", 1)[0] if m.group(0).startswith("System") else _call_args("(" + rest)
            parts = [x.strip() for x in args.split(",") if x.strip()]
            lits = [re.fullmatch(r"\"([^\"]*)\"", x) for x in parts]
            prof = [x for lt in lits for x in re.split(r"\s*,\s*", lt.group(1)) if x] if parts and all(lits) else None
            if prof is None or prof not in out:
                out.append(prof)
    return out


def _app_props(idx, mod):
    """Spring Boot externalized configuration of one module: application.properties/.yml (classpath root and
    config/), then the application-{profile} files of each profile named in spring.profiles.active /
    spring.profiles.include, a profile file overriding the base values (later profiles win). -> (props, active
    profiles or None when the files do not decide them: no profile set, or set to a placeholder such as
    ${SPRING_PROFILES_ACTIVE} or a Maven @token@)."""
    base_docs = _config_docs(idx, mod, "application")
    tokens = _maven_filter_props(idx, mod)
    profiles = _expand_groups(_file_profiles(base_docs, tokens[0] if tokens else None), _profile_groups(base_docs))
    return _props_under(idx, mod, base_docs, profiles or []), profiles


def _app_props_builds(idx, mod):
    """The configuration of each other Maven build of the module (a profile built with -P<id>, when resources are
    filtered): [props], the same reading as _app_props with that build's @token@ values."""
    tokens = _maven_filter_props(idx, mod)
    if len(tokens) < 2:
        return []
    base_docs = _config_docs(idx, mod, "application")
    out = []
    for t in tokens[1:]:
        profiles = _expand_groups(_file_profiles(base_docs, t), _profile_groups(base_docs))
        out.append(_props_under(idx, mod, base_docs, profiles or []))
    return out


class _Sink:
    """A fact collector that keeps nothing (a trial run of a detector step)."""
    def add(self, *a, **k):
        return None


_UNKNOWN = object()      # a value some source gives but the files do not spell out


def _deployment_settings(idx):
    """What the repository's deployment files hand to the JVM, which Spring Boot ranks above application.properties:
    environment variables (Dockerfile ENV, compose `environment:`, .env files, Kubernetes env) and command-line
    settings (-Dkey=value system properties, --key=value arguments). -> ({ENV_NAME: {values}}, {property: {values}});
    a value given through another variable is _UNKNOWN."""
    cached = idx.__dict__.get("_java_deploy")
    if cached is not None:
        return cached
    env, args = {}, {}
    val = lambda v: _UNKNOWN if "$" in v or _is_placeholder(v) else v
    for rel in sorted(set(idx.config_files) | set(getattr(idx, "k8s_files", ()))):
        fn = os.path.basename(rel)
        k8s = rel in getattr(idx, "k8s_files", ())
        if not (k8s or fn.startswith(("Dockerfile", "docker-compose", "compose", ".env"))):
            continue
        text = _read_rel(idx, rel)
        if not text:
            continue
        text = "\n".join(l for l in text[:400000].splitlines() if not l.lstrip().startswith("#"))
        for m in re.finditer(r"(?:^|[\s\-\"'\[,])([A-Z][A-Z0-9_]*)[\"']?[ \t]*[:=][ \t]*[\"']?([^\s\"'#\]]+)", text, re.M):
            env.setdefault(m.group(1), set()).add(val(m.group(2).rstrip(",")))
        for m in re.finditer(r"^\s*ENV\s+([A-Z][A-Z0-9_]*)[ \t]+[\"']?([^\s\"'=]+)[\"']?\s*$", text, re.M):
            env.setdefault(m.group(1), set()).add(val(m.group(2)))
        for m in re.finditer(r"name:\s*[\"']?([A-Z][A-Z0-9_]*)[\"']?\s*\n\s*value:\s*[\"']?([^\s\"'#]+)", text):
            env.setdefault(m.group(1), set()).add(val(m.group(2)))
        for m in re.finditer(r"(?<![\w$\-])(?:-D|--)([a-z][\w.\-]*\.[\w.\-]+)=[\"']?([^\s\"',\]]+)", text):
            args.setdefault(m.group(1), set()).add(val(m.group(2)))
    idx.__dict__["_java_deploy"] = (env, args)
    return env, args


class _ModuleConfig:
    """Every configuration a Spring Boot module may run under, as far as the repository shows: the application
    files under the profiles they activate, under each other profile they describe when the profile is not fixed
    by the files, and the settings of the deployment files. A condition is decided only when every one agrees."""

    def __init__(self, idx, mod):
        self.present = mod is not None
        self.scenarios = []           # property maps, one per profile set the module may run under
        self.profile_sets = []        # profile lists (None: not decided by the files)
        env, args = _deployment_settings(idx)
        self.env, self.args = env, args
        if mod is None:               # no Spring Boot application module in the repository: nothing is known
            self.profile_sets = [None]
            return
        base_docs = _config_docs(idx, mod, "application")
        self.present = bool(base_docs)
        named = set()                 # profiles the files describe
        for gate, _d in base_docs:
            if gate is not None:
                named.update(x for x in re.findall(r"[\w\-]+", str(gate)))
        for sub in ("", "config/"):
            try:
                names = sorted(os.listdir(os.path.join(idx.root, f"{mod}src/main/resources/{sub}")))
            except OSError:
                names = []
            for fn in names:
                m = re.fullmatch(r"application-([\w\-]+)\.(?:properties|ya?ml)", fn)
                if m:
                    named.add(m.group(1))
        # a Maven build that filters the files: the profiles of the default build, and of each other build profile
        tokens = _maven_filter_props(idx, mod)
        cands = []
        for t in tokens or [None]:
            p = _file_profiles(base_docs, t)
            if p not in cands:
                cands.append(p)
        for v in sorted(env.get("SPRING_PROFILES_ACTIVE", set()) | args.get("spring.profiles.active", set()), key=str):
            p = None if v is _UNKNOWN else _split_profiles(v)
            if p not in cands:
                cands.append(p)
        # profiles the code adds: each configuration so far, also with them (the call may not run on every start)
        for extra in _code_profiles(idx, mod):
            for p in list(cands):
                q = None if extra is None or p is None else list(dict.fromkeys(p + extra))
                if q not in cands:
                    cands.append(q)
        groups = _profile_groups(base_docs)
        cands = [_expand_groups(p, groups) for p in cands]
        for p in cands:
            self.profile_sets.append(p)
            if p is not None:
                self.scenarios.append(_props_under(idx, mod, base_docs, p))
            else:                     # the environment decides: the default run and each profile the files describe
                self.scenarios.append(_props_under(idx, mod, base_docs, []))
                for n in sorted(named):
                    self.scenarios.append(_props_under(idx, mod, base_docs, _expand_groups([n], groups) or [n]))

    def values(self, key):
        """The values a property may have: None for 'not set', _UNKNOWN for a placeholder."""
        out = set()
        for props in self.scenarios:
            v = props.get(key)
            out.add(None if v is None else _UNKNOWN if _is_placeholder(v) else str(v).strip())
        if not self.scenarios:
            out.add(None)
        # relaxed binding: APP_SECURITY_ENABLED is app.security.enabled (dots to underscores, dashes dropped)
        out |= self.args.get(key, set()) | self.env.get(re.sub(r"[^A-Za-z0-9]", "_", key.replace("-", "")).upper(), set())
        return out


def _merge(verdicts):
    """One verdict from several possible configurations: the common one, else None (cannot be decided)."""
    vs = set(verdicts)
    return vs.pop() if len(vs) == 1 else None


def _conditions_hold(ann, cfgs, consts=None):
    """True / False / None (unknown) for the @ConditionalOnProperty and @Profile annotations of a bean class or
    @Bean method, under the module configurations `cfgs` (see _ModuleConfig):
    @ConditionalOnProperty(prefix, name|value, havingValue, matchIfMissing) matches when the property is set and
    not "false" (or equals havingValue, case-insensitively); @Profile("p") / ("!p") against the active profiles.
    Unknown, never False, when the answer is not in the files: a property no file sets (the environment or a
    location that is not read may), a placeholder value, a profile that the files leave open or that an
    annotation names through an expression or an unresolved constant, or configurations that disagree."""
    if isinstance(cfgs, _ModuleConfig):
        cfgs = [cfgs]
    return _merge(_conditions_one(ann, c, consts or {}) for c in cfgs) if cfgs else None


def _conditions_one(ann, cfg, consts):
    results = []
    for m in re.finditer(r"@ConditionalOnProperty\s*\(((?:[^()]|\([^()]*\))*)\)", ann):
        a = m.group(1)
        pre = re.search(r"\bprefix\s*=\s*\"([^\"]*)\"", a)
        nm = re.search(r"\b(?:name|value)\s*=\s*(\{[^}]*\}|\"[^\"]*\")", a) or re.match(r"\s*(\{[^}]*\}|\"[^\"]*\")", a)
        hv = re.search(r"\bhavingValue\s*=\s*\"([^\"]*)\"", a)
        mim = re.search(r"\bmatchIfMissing\s*=\s*(true|false)", a)
        if not nm or (re.search(r"\bprefix\s*=", a) and not pre) or (re.search(r"\bhavingValue\s*=", a) and not hv):
            results.append(None)       # a name, prefix or value that is not a literal
            continue
        for name in re.findall(r"\"([^\"]*)\"", nm.group(1)):
            key = (pre.group(1).rstrip(".") + "." if pre and pre.group(1) else "") + name
            oks = set()
            for val in cfg.values(key):
                if val is _UNKNOWN:
                    oks.add(None)
                elif val is None:
                    oks.add(True if mim and mim.group(1) == "true" else None)
                else:
                    oks.add(val.lower() == hv.group(1).lower() if hv and hv.group(1) else val.lower() != "false")
            results.append(_merge(oks))
    for pm in re.finditer(r"@Profile\s*\(((?:[^()\"]|\"(?:[^\"\\]|\\.)*\"|\([^()]*\))*)\)", ann):
        body = re.sub(r"^\s*value\s*=\s*", "", pm.group(1).strip()).strip().strip("{}")
        exprs = []
        for part in [x.strip() for x in re.split(r",(?=(?:[^\"]*\"[^\"]*\")*[^\"]*$)", body) if x.strip()]:
            lit = re.fullmatch(r"\"([^\"]*)\"", part)
            exprs.append(lit.group(1) if lit else consts.get(".".join(part.split(".")[-2:])))
        if not exprs or any(e is None or re.search(r"[&|()]", e) for e in exprs):
            results.append(None)       # a profile expression, or a constant that is not found
            continue
        oks = set()
        for active in cfg.profile_sets:
            if active is None:         # the profiles may come from the environment or the command line
                oks.add(None)
            else:
                act = active or ["default"]
                oks.add(any((e[1:].strip() not in act) if e.startswith("!") else (e in act) for e in exprs))
        results.append(_merge(oks))
    return False if False in results else None if None in results else True


# Actuator endpoints that exist without extra beans or dependencies (Spring Boot 2.x/3.x), and whether each only
# reports health or telemetry (infrastructure) or exposes internals (a management entry point).
ACTUATOR_ENDPOINTS = {"health": True, "info": True, "metrics": True, "beans": False, "caches": False, "conditions": False,
                      "configprops": False, "env": False, "heapdump": False, "loggers": False, "mappings": False,
                      "scheduledtasks": False, "threaddump": False}
# further operations of an endpoint: its write operations and the @Selector read operations Boot maps below its id
# (env/{toMatch}, configprops/{prefix}, loggers/{name}, caches/{cache}, metrics/{requiredMetricName}, sbom/{id}). The health
# of a component or group, health/{*path} (all remaining segments), is not emitted yet: no route label for a match-all
# selector is settled (one segment /* or every segment /**)
ACTUATOR_EXTRA_METHODS = {"loggers": [("GET", "/:param"), ("POST", "/:param")], "caches": [("GET", "/:param"), ("DELETE", ""), ("DELETE", "/:param")],
                          "env": [("GET", "/:param")], "configprops": [("GET", "/:param")], "metrics": [("GET", "/:param")],
                          "sbom": [("GET", "/:param")]}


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


def _provided_app(repo, facts, app, mod, scoped=False, build_props=None, alt=None):
    """Routes, stores and prefixes the starters of one application provide. With build_props (the configuration of
    another Maven build) and alt (a list), only collects that build's routes into alt."""
    idx = repo.idx
    builds = {}
    for d in dict.fromkeys([mod, ""]):
        for name in ("pom.xml", "build.gradle", "build.gradle.kts"):
            t = _read_rel(idx, d + name)
            if t:
                builds[d + name] = t
    props = build_props if build_props is not None else _app_props(idx, mod)[0]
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
                    routes.append((meth, f"{base}/{e}{suffix}", infra if meth == "GET" else False, "spring-boot-starter-actuator", rel, lines, ln))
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
                routes.append(("GET", docs.rstrip("/") + ".yaml/{group}", True, "springdoc-openapi", rel, lines, ln))   # and its YAML form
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
        reactive = re.search(r"webflux", allb) and not re.search(r"spring-boot-starter-web\b(?!flux)|spring-boot-starter-jersey|webmvc|servlet-api|spring-boot-starter-(?:tomcat|jetty|undertow)\b"
                                                               # starters that bring Spring MVC with them: Boot then runs a servlet application even with WebFlux present
                                                               r"|spring-boot-starter-(?:data-rest|websocket|hateoas|web-services|oauth2-authorization-server)\b|spring-data-rest|vaadin", allb)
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
    # static resources: Boot's resource handler serves classpath:/static, /public, /resources and /META-INF/resources under
    # spring.mvc.static-path-pattern (default /**) unless spring.web.resources.add-mappings is false; content is either in
    # the sources, built into the classpath by a front-end build, or implied by a forward to /index.html
    allb_ = re.sub(r"<!--.*?-->", " ", " ".join(builds.values()), flags=re.S)
    web = re.search(r"spring-boot-starter-web(?:flux)?\b|spring-webmvc|spring-webflux", allb_)
    if web and not any(str(props.get(k, "")).strip().lower() == "false" for k in ("spring.web.resources.add-mappings", "spring.resources.add-mappings")):
        ev = None
        for sub in ("static", "public", "resources", "META-INF/resources"):
            d = os.path.join(idx.root, f"{mod}src/main/resources/{sub}")
            if os.path.isdir(d) and any(files for _r, _d, files in os.walk(d)):
                ev = next((sf2 for sf2 in idx.files.values() if sf2.path.startswith(f"{mod}src/main/resources/{sub}/")), None) or ("dir", f"{mod}src/main/resources/{sub}")
                break
        if ev is None:
            for d in dict.fromkeys([mod, ""]):
                for fn in ("angular.json", "package.json", "vite.config.ts", "vite.config.js", "vite.config.mjs", "webpack.config.js", "webpack.config.ts"):
                    t = _read_rel(idx, d + fn)
                    m = t and re.search(r"(?:target/classes|build/resources/main|src/main/resources)/(?:static|public|resources|META-INF/resources)\b", t)
                    if m:
                        ev = ("text", d + fn, t.splitlines(), t[:m.start()].count("\n") + 1)
                        break
                if ev:
                    break
        if ev is None:
            fw = next(((sf2, m) for sf2 in sorted(repo.files, key=lambda f: f.path)
                       for m in [re.search(r"getRequestDispatcher\(\s*\"/index\.html\"\s*\)\s*\.forward|\"forward:/index\.html\"", sf2.text)] if m), None)
            if fw:
                ev = ("text", fw[0].path, fw[0].lines, fw[0].line_of_offset(fw[1].start()))
        if ev is not None:
            pat = str(props.get("spring.webflux.static-path-pattern" if "webflux" in web.group(0) else "spring.mvc.static-path-pattern", "/**")).strip() or "/**"
            if isinstance(ev, tuple) and ev[0] == "text":
                routes.append(("GET", pat, False, "static resources", ev[1], ev[2], ev[3]))
            else:
                rel0 = ev.path if not isinstance(ev, tuple) else next(iter(builds))
                routes.append(("GET", pat, False, "static resources", rel0, (ev.lines if not isinstance(ev, tuple) else builds[rel0].splitlines()), 1))
    # schema migration tools keep their history in a table of the application's database: written by the migration at
    # startup, read by their Actuator endpoint
    history = []
    allb = " ".join(builds.values())
    for dep, key, table, endpoint in ((r"liquibase-core|spring-boot-starter-liquibase", "spring.liquibase", "databasechangelog", "liquibase"),
                                      (r"flyway-core|spring-boot-starter-flyway", "spring.flyway", "flyway_schema_history", "flyway")):
        dm = _main_dependency(re.sub(r"<!--.*?-->", " ", allb, flags=re.S), dep)
        if not dm or str(props.get(key + ".enabled", "")).strip().lower() == "false":
            continue
        name = str(props.get(key + (".database-change-log-table" if endpoint == "liquibase" else ".table"), "") or table).strip()
        rel = next((r for r, t in builds.items() if re.search(dep, t)), None)
        if rel and not _is_placeholder(name):
            history.append((name.lower(), endpoint, rel, builds[rel].splitlines(), builds[rel][:re.search(dep, builds[rel]).start()].count("\n") + 1))
    for name, endpoint, rel, lines, ln in history:
        facts.add("store_access", DET, text_evidence(rel, lines, ln, None, DET), file=app.path, technology=repo.tech, operation="write", logical_name=name, method=f"{endpoint} migration at startup")
    if alt is not None:
        alt.extend(routes)
        return
    for bp in _app_props_builds(idx, mod):
        # another Maven build (-P<id>) can turn a starter's route on or off: such a route is conditional
        other = []
        _provided_app(repo, _Sink(), app, mod, scoped, build_props=bp, alt=other)
        mine, theirs = {(r[0], r[1]) for r in routes}, {(r[0], r[1]) for r in other}
        conditional |= {r[1] for r in routes if (r[0], r[1]) not in theirs}
        for r in other:
            if (r[0], r[1]) not in mine:
                routes.append(r)
                mine.add((r[0], r[1]))
                conditional.add(r[1])
    if not routes:
        return
    facts.add("router", DET, _ev(app, 1), file=app.path, local="<provided>", own_prefix="", root=True)
    if mgmt_router is not None:
        facts.add("router", DET, _ev(app, 1), file=app.path, local="<management>", own_prefix=mgmt_router, root=True, no_global_prefix=True)
    for meth, path, infra, pkg, rel, lines, ln in routes:
        router = "<management>" if mgmt_router is not None and pkg == "spring-boot-starter-actuator" else "<provided>"
        fid = facts.add("entry_point", DET, text_evidence(rel, lines, ln, None, DET), file=app.path, protocol="http", method=meth, path=path, router=router,
                        route_controls=[], handler_scope="provided", provided_by=pkg, infrastructure=infra, **({"conditional": True} if path in conditional else {}))
        for name, endpoint, hrel, hlines, hln in history:
            if pkg == "spring-boot-starter-actuator" and meth == "GET" and path.endswith("/" + endpoint):     # the endpoint lists the applied migrations
                facts.add("store_access", DET, text_evidence(hrel, hlines, hln, None, DET), file=app.path, technology=repo.tech, operation="read", logical_name=name,
                          method=f"{endpoint} endpoint", entry_fact=fid)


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


# a task of the GenerateTask type, its registration arguments possibly over several lines:
# tasks.register<GenerateTask>(\n "x"\n) {, task x(type: GenerateTask) {, register("x", GenerateTask::class.java) {,
# tasks.withType<GenerateTask>().configureEach {
GRADLE_GENTASK_RX = re.compile(r"\bGenerateTask\b(?:::class(?:\.java)?)?\s*>?\s*\)?\s*(?:\((?:[^(){};]|\([^(){};]*\))*\)\s*)?(?:\.\s*\w+\s*(?:\(\s*\)\s*)?)?\{")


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
                # one generation per block: the extension, and every task registered with the GenerateTask type
                # (tasks.register<GenerateTask>("x") {, task x(type: ..GenerateTask) {); import lines and comments are not blocks
                text = re.sub(r"(?m)^\s*(?:import\b|//).*$", "", text)
                for bm in list(re.finditer(r"\bopenApiGenerate\s*\{", text)) + list(re.finditer(GRADLE_GENTASK_RX, text)):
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
    groups, line_of = {}, {}
    key_rx = re.compile(r"\s*(?:\"([^\"]*)\"|'([^']*)'|(/[^\s:]*(?::[^\s:]+)*))\s*:")
    for k, l in enumerate(lines):                 # one pass: the first line that opens each path key
        km = key_rx.match(l) if "/" in l else None
        if km:
            line_of.setdefault(next(g for g in km.groups() if g is not None), k + 1)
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
        ln = line_of.get(str(path), 1)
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
                    cids = [facts.add("control", DET, _ev(sf2, sig or info["start"]), file=f2, control_kind=k, name=n, scope="route", **repo.sec_cond(n, sf2.text)) for k, n, _f in sec]
                    if router == c2:
                        r = _router_for(idx, repo, facts, f2, router, opened, cctl)
                    else:
                        # the delegate is a proxied bean, not a controller: its class-level method security guards every
                        # operation whose own annotation does not replace it
                        r = router
                        cids += [facts.add("control", DET, _ev(sf2, cl), file=cf, control_kind=k, name=n, scope="route", **repo.sec_cond(n, sf2.text)) for k, n, cl, fam, cf in cctl if fam not in opened]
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
    _security_chains(idx, repo, facts)
    for sf in repo.files:
        _file(idx, sf, facts, repo)
    _openapi_generated(idx, repo, facts)
    _auth_hooks(idx, repo, facts, getattr(repo, "chains", []))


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
        facts.add("router", DET, _ev(rsf, info["start"] if info else 1), file=rfile, local=var, own_prefix=repo.path(facts, rsf, info["start"] if info else 1, _own_prefix(repo.class_ann.get((rfile, rcls), ""))), root=True)
        for kind, name, ln, fam, cfile in cctl:
            if fam not in lifted:
                facts.add("control", DET, _ev(idx.files[cfile], ln), file=cfile, control_kind=kind, name=name, scope="router", router=var, router_file=rfile, ordered=False, **repo.sec_cond(name, idx.files[cfile].text))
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
    alldecls = None
    for ent, fields in sorted(repo.lazy.items()):
        if ent not in text or sf.path == repo.entities.get(ent, (0, ""))[1]:
            continue
        if alldecls is None:       # every variable declaration of the file, whatever its type
            alldecls = list(re.finditer(r"\b([A-Z]\w*(?:\.[A-Z]\w*)*)(?:<[^<>()]*(?:<[^<>()]*>[^<>()]*)*>)?(?:\[\])*\s+(\w+)\s*([,)=;:])", text))
        # declarations of the entity type: (offset, name, managed). A @RequestBody / @ModelAttribute parameter is built by
        # the request binder and a `new Ent(..)` local by the code: neither is attached to a persistence context
        # A declaration of the same name with another type (a DTO parameter in a later method) hides the entity one
        decls = []
        for d in alldecls:
            if d.group(1).split(".")[-1] != ent:
                decls.append((d.start(), d.group(2), False))
                continue
            before = text[max(0, d.start() - 200):d.start()]
            bound = re.search(r"@(?:RequestBody|ModelAttribute|RequestPart)\b(?:\s*\([^()]*\))?\s*(?:@[\w.]+(?:\s*\([^()]*\))?\s*)*(?:final\s+)?$", before)
            new = d.group(3) == "=" and re.match(r"\s*new\s+" + re.escape(ent) + r"\b", text[d.end():])
            decls.append((d.start(), d.group(2), not (bound or new)))
        if not any(x[2] for x in decls):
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


# a method declaration line: optional modifiers, a return type, the name; not `return x(`, `new X(` or an assignment
_METHOD_DECL_RX = re.compile(r"\s*(?:@[\w.]+(?:\([^()]*\))?\s+)*(?:(?:public|protected|private|static|final|default|abstract|synchronized)\s+)*"
                             r"(?!(?:return|new|throw|else|case|yield|assert)\b)(?:<[^>]*>\s*)?[A-Za-z_][\w.]*(?:<[^=;(]*>)?(?:\[\])*\s+(\w+)\s*\(")


# the same, at the start of a line and allowed to continue over line breaks (List<Object[]>\n computeStats() {)
_METHOD_DECL_ML_RX = re.compile(r"^" + _METHOD_DECL_RX.pattern, re.M)


def _block_end(text, start):
    """Offset just past the `}` that closes the first `{` at or after `start` (string literals skipped)."""
    i = text.find("{", start)
    if i < 0:
        return len(text)
    depth, q, n = 0, None, len(text)
    while i < n:
        ch = text[i]
        if q:
            if ch == "\\":
                i += 1
            elif ch == q:
                q = None
        elif ch in "\"'":
            q = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return n


CHAIN_METHOD_RX = re.compile(r"\b(?:SecurityFilterChain|SecurityWebFilterChain)\s+(\w+)\s*\(|\bvoid\s+(configure)\s*\(\s*(?:final\s+)?(?:HttpSecurity|ServerHttpSecurity)\b")
CHAIN_DSL_RX = r"authorizeHttpRequests|authorizeRequests|authorizeExchange"
CHAIN_SCOPE_RX = re.compile(r"\.(securityMatchers?|antMatcher|mvcMatcher|regexMatcher|requestMatcher|requestMatchers(?=\(\s*(?:\)|\(?\s*\w+\s*\)?\s*->)))\s*\(")


def _filter_chains(sf, repo, C):
    """The Spring Security filter chains a file declares, in the order Spring consults them (@Order, then declaration):
    [dict(body, offset, cond, scope, scope_unknown)]. Each SecurityFilterChain / SecurityWebFilterChain @Bean method (or
    WebSecurityConfigurerAdapter.configure(HttpSecurity)) is one chain with its own rule list; `scope` holds the path
    patterns of its securityMatcher (empty: every request). A chain whose class or method @Profile /
    @ConditionalOnProperty is false is left out; `cond` marks one whose registration cannot be decided. Rules written
    outside those methods: the whole file is read as one chain, as far as its class is active."""
    text = sf.text
    first = re.search(CHAIN_DSL_RX, text)
    if not first:
        return []
    methods = {(name, sig): ann for name, ann, _top, sig in _annotated_methods(sf.lines, 1, len(sf.lines))}
    spans = []
    for m in CHAIN_METHOD_RX.finditer(text):
        end = _block_end(text, m.end())
        semi = text.find(";", m.end())
        if 0 <= semi < text.find("{", m.end()) or (spans and m.start() < spans[-1][1]):
            continue                              # an abstract declaration, or a match inside the previous method
        spans.append((m.start(), end, m.group(1) or m.group(2)))
    dsl = [x.start() for x in re.finditer(SEC_RULE_RX, text)] + [x.start() for x in re.finditer(CHAIN_DSL_RX, text)]
    whole = not spans or any(not any(s <= o < e for s, e, _n in spans) for o in dsl)
    out = []
    for k, (s, e, name) in enumerate([(0, len(text), None)] if whole else spans):
        cls = C.class_at(sf.path, sf.line_of_offset(first.start() if whole else s))
        if (sf.path, cls) in repo.inactive:
            continue
        cond = (sf.path, cls) in repo.uncertain
        anns = [repo.class_ann.get((sf.path, cls), "")]
        for (_s, _e, n) in (spans if whole else [(s, e, name)]):
            line = sf.line_of_offset(_s)
            anns.append(next((a for (mn, sig), a in methods.items() if mn == n and abs(sig - line) <= 2), ""))
        if whole:                                 # several methods read as one list: any condition makes it uncertain
            cond = cond or any(repo.holds(sf.path, a) is not True for a in anns[1:])
        else:
            ok = repo.holds(sf.path, anns[1])
            if ok is False:
                continue
            cond = cond or ok is None
        # a registration condition this reader does not evaluate (@ConditionalOnMissingBean, @ConditionalOnExpression, ..)
        cond = cond or any(re.search(r"@Conditional(?!OnProperty\b)\w*", a) for a in anns)
        body = text[s:e]
        scope, unknown = [], False
        # the authorization rules themselves: a matcher inside them (requestMatchers(AntPathRequestMatcher.antMatcher(
        # "/h2/**")).permitAll()) belongs to a rule, not to the chain's scope
        rule_spans = []
        for dm in re.finditer(r"\b(?:" + CHAIN_DSL_RX + r")\s*\(", body):
            rule_spans.append((dm.end(), dm.end() + len(_call_args(body[dm.end() - 1:]))))
        for sm in () if whole else CHAIN_SCOPE_RX.finditer(body):
            if any(a <= sm.start() < b for a, b in rule_spans) or re.search(r"RequestMatchers?\s*$", body[:sm.start()]):
                continue
            args = _call_args(body[sm.end() - 1:])
            if sm.group(1) == "requestMatchers" and not args.strip():  # http.requestMatchers().antMatchers("/api/**").and()
                nxt = re.match(r"\s*\)\s*\.\w+\s*\(", body[sm.end():])
                args = _call_args(body[sm.end() + nxt.end() - 1:]) if nxt else ""
            pats = [] if sm.group(1) == "regexMatcher" else re.findall(r"\"([^\"]*)\"", args)
            scope += pats
            unknown = unknown or not pats
        om = next((o for o in (re.search(r"@Order\s*\(\s*(?:value\s*=\s*)?([^)]*)\)", a) for a in reversed(anns)) if o), None)
        order = float("inf")
        if om:
            o = om.group(1).strip()
            order = float(o) if re.fullmatch(r"-?\d+", o) else float("-inf") if "HIGHEST" in o else float("inf") if "LOWEST" in o else None
            if order is None:                     # an order this reader cannot rank
                order, cond = float("inf"), True
        out.append(dict(body=body, offset=s, cond=cond or unknown, scope=[] if unknown else list(dict.fromkeys(scope)), scope_unknown=unknown, order=(order, k)))
    out.sort(key=lambda c: c["order"])
    return out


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
    # ---- Spring Security filter chains: emitted repository-wide by _security_chains (they are ordered together)
    chains = repo.file_chains.get(sf.path, [])
    off_chain = "org.springframework.security" in text and not chains and bool(re.search(r"authorizeHttpRequests|authorizeRequests|authorizeExchange", text))
    for m in () if off_chain else re.finditer(r"csrf\(\)\s*\.disable\(\)|\.csrf\(\s*\w+\s*->\s*\w+\.disable\(\)\s*\)|csrf\(AbstractHttpConfigurer::disable\)", text):
        facts.add("weakness", DET, _ev(sf, sf.line_of_offset(m.start())), file=sf.path, weakness_kind="csrf_disabled", name="Spring Security CSRF protection disabled")
    _controllers(idx, sf, facts, repo)


def _scope_base(p):
    return re.sub(r"/?\*\*?$", "", p).rstrip("/")


def _scopes_overlap(a, b):
    """Whether two chain scopes (path patterns; [] for every request) can match the same request."""
    if not a or not b:
        return True
    for x in a:
        for y in b:
            bx, by = _scope_base(x), _scope_base(y)
            if "*" in bx or "*" in by or "{" in bx or "{" in by or bx == by or bx.startswith(by + "/") or by.startswith(bx + "/") or not bx or not by:
                return True
    return False


def _security_chains(idx, repo, facts):
    """Every Spring Security filter chain of the repository, in the order Spring consults them: by @Order, and for
    chains of one file with the same order, by declaration. Chains of different files with the same order have no
    order the sources fix (bean registration order): neither takes requests away from the other, and a chain that
    may lose requests to such a one, or to an uncertain earlier chain, is conditional."""
    C = idx.classes
    allc = []
    for sf in sorted(repo.files, key=lambda f: f.path):
        if "org.springframework.security" not in sf.text:
            continue
        chs = _filter_chains(sf, repo, C)
        repo.file_chains[sf.path] = chs
        for ch in chs:
            ch["sf"] = sf
            allc.append(ch)
    allc.sort(key=lambda c: (c["order"][0], c["sf"].path, c["order"][1]))
    for n, ch in enumerate(allc):
        taken, shadowed = [], False       # routes the chains before this one handle; whether one of those is uncertain
        for k, e in enumerate(allc):
            same_file = e["sf"].path == ch["sf"].path
            if k == n or (same_file and k > n) or e["order"][0] > ch["order"][0]:
                continue                  # this chain itself, or one Spring consults after it
            definite = same_file or e["order"][0] < ch["order"][0]
            if e["cond"] or e["scope_unknown"] or not definite:
                shadowed = shadowed or _scopes_overlap(e["scope"] if not e["scope_unknown"] else [], ch["scope"])
            else:
                taken += [("ANY", pt) for pt in e["scope"]] if e["scope"] else [("ANY", "/**")]
        ch["taken"] = taken
        _emit_chain(ch["sf"], facts, ch, taken, shadowed)
    repo.chains = allc


# Spring Security extension points the framework calls while it authenticates a request, by the interface an application
# bean implements (or a @Bean method returns) -> the method Spring calls on it
AUTH_BEAN_METHODS = {"JwtDecoder": "decode", "ReactiveJwtDecoder": "decode", "OpaqueTokenIntrospector": "introspect",
                     "ReactiveOpaqueTokenIntrospector": "introspect", "JwtAuthenticationConverter": "convert",
                     "ReactiveJwtAuthenticationConverter": "convert", "UserDetailsService": "loadUserByUsername",
                     "ReactiveUserDetailsService": "findByUsername", "AuthenticationProvider": "authenticate"}
# the beans each authentication mechanism of a filter chain consults on every request it authenticates
AUTH_MECHANISMS = [(r"\.jwt\s*\(|\bjwt\s*\(\s*(?:withDefaults|Customizer)", ("JwtDecoder", "ReactiveJwtDecoder", "JwtAuthenticationConverter", "ReactiveJwtAuthenticationConverter", "Converter<Jwt")),
                   (r"\bopaqueToken\s*\(", ("OpaqueTokenIntrospector", "ReactiveOpaqueTokenIntrospector")),
                   (r"\bhttpBasic\s*\(", ("UserDetailsService", "ReactiveUserDetailsService", "AuthenticationProvider"))]


def _auth_beans(idx, repo, types):
    """Application beans of the given Spring Security types: [(file, symbol, line)] for each active class implementing one
    (the method Spring calls on it) and each @Bean method declared to return one (its body, lambdas included, is the
    bean's code)."""
    out, C = [], idx.classes
    for t in types:
        base = t.split("<")[0]
        meth = AUTH_BEAN_METHODS.get(base, "convert")
        for f, c in C.impls.get(base, ()):
            sf = idx.files.get(f)
            if sf is None or sf.lang != "java" or sf.is_test or (f, c) in repo.ifaces or not repo.is_bean(f, c):
                continue
            if "<" in t and not any(b == base and g == t.split("<")[1] for b, g in C.classes[(f, c)].get("bases", ())):
                continue                  # Converter<Jwt, ..> only, not every Converter
            out.append((f, f"{c}.{meth}", C.classes[(f, c)]["start"]))
    rx = re.compile(r"(?:^|\s)(" + "|".join(re.escape(t.split("<")[0]) for t in types) + r")\s*(<[^()]*>)?\s+(\w+)\s*\(")
    for sf in sorted(repo.files, key=lambda f: f.path):
        if "@Bean" not in sf.text or not any(t.split("<")[0] in sf.text for t in types):
            continue
        for name, ann, _top, sig in _annotated_methods(sf.lines, 1, len(sf.lines)):
            m = rx.search(sf.lines[sig - 1])
            if not re.search(r"@Bean\b", ann) or not m or m.group(3) != name:
                continue
            if m.group(1) not in types and not (m.group(1) + (m.group(2) or "").replace(" ", "")).startswith(tuple(t for t in types if "<" in t)):
                continue                  # Converter<Jwt, ..> only, not every Converter
            cls = C.class_at(sf.path, sig)
            if cls and (sf.path, cls) not in repo.inactive and repo.holds(sf.path, ann) is not False:
                out += _bean_returned_code(idx, sf, cls, sig)
    return out


def _main_dependency(text, dep):
    """Whether a build declares `dep` for the application itself, not only for its tests: a Maven <dependency> without
    <scope>test</scope>, a Gradle line without a test configuration (testImplementation, testRuntimeOnly, ..)."""
    for m in re.finditer(dep, text):
        so, sc = text.rfind("<dependency>", 0, m.start()), text.rfind("</dependency>", 0, m.start())
        if so > sc:                           # inside a Maven <dependency> element
            end = text.find("</dependency>", m.start())
            if not re.search(r"<scope>\s*test\s*</scope>", text[so:end if end >= 0 else len(text)]):
                return True
            continue
        ls = text.rfind("\n", 0, m.start()) + 1
        le = text.find("\n", m.start())
        if not re.search(r"\btest\w*\b", text[ls:le if le >= 0 else len(text)]):
            return True
    return False


def _bean_returned_code(idx, sf, cls, sig):
    """The application code of the object a @Bean method returns, which the framework calls later: a lambda or an
    anonymous class written in a return statement (or assigned to the returned variable), a this::m / Type::m method
    reference. The rest of the factory body runs once, when the bean is created; a library object built there runs no
    application code. -> [(file, symbol, line)]"""
    text = sf.text
    start = sum(len(x) + 1 for x in sf.lines[:sig - 1])
    ob = text.find("{", start)
    if ob < 0:
        return []
    end = _block_end(text, start)
    body = text[ob + 1:end - 1]

    def stmt_end(k):                      # end of the expression starting at body offset k (the `;` at depth 0)
        d = 0
        while k < len(body):
            ch = body[k]
            d += ch in "({[" ; d -= ch in ")}]"
            if (ch == ";" and d <= 0) or d < 0:
                return k
            k += 1
        return k

    def code(k, seen=()):
        e = body[k:stmt_end(k)].strip()
        line = sf.line_of_offset(ob + 1 + k + (len(body[k:]) - len(body[k:].lstrip())))
        if re.match(r"(?:\w+|\([^()]*\))\s*->", e):
            return [(sf.path, f"<anon:{line}>", line)]
        an = re.match(r"new\s+[\w.]+\s*(?:<[^()]*>)?\s*\([^()]*\)\s*\{", e)
        if an:                            # anonymous class: its methods
            return [(sf.path, f"{cls}.{mm.group(1)}", line) for mm in re.finditer(r"(?:public|protected)\s+[\w<>\[\], ?]+\s+(\w+)\s*\(", e[an.end():])]
        mr = re.fullmatch(r"(this|[A-Z]\w*)\s*::\s*(\w+)", e)
        if mr:
            if mr.group(1) == "this":
                return [(sf.path, f"{cls}.{mr.group(2)}", line)]
            tf = idx.type_file(sf, mr.group(1))
            return [(tf, f"{mr.group(1)}.{mr.group(2)}", line)] if tf else []
        if re.fullmatch(r"\w+", e) and e not in seen:   # the variable a lambda was assigned to
            am = list(re.finditer(r"\b" + e + r"\s*=\s*(?!=)", body[:k]))
            got = code(am[-1].end(), seen + (e,)) if am else []
            # the call graph names a lambda held by a local variable after the variable
            return got + [(f, e, ln) for f, sym, ln in got if sym.startswith("<anon:")]
        return []

    out, depth = [], 0
    prev = 0
    for rm in re.finditer(r"\breturn\b", body):
        seg = body[prev:rm.start()]
        depth += seg.count("{") - seg.count("}")
        prev = rm.start()
        if depth == 0:                    # a return of the factory method itself, not of a lambda inside it
            out += code(rm.end())
    return out


def _auth_hooks(idx, repo, facts, chains):
    """The application code Spring Security runs while it authenticates each request of a filter chain (a JwtDecoder
    or OpaqueTokenIntrospector bean for oauth2ResourceServer, the UserDetailsService / AuthenticationProvider for
    httpBasic): code of every route that requires authentication. One hook per file that declares routes of the chain's
    module, so each applies to those routes (the authenticated ones among them)."""
    mod = lambda p: p.split("src/main/")[0] if "src/main/" in p else ""
    ep_files = sorted({e["file"] for e in facts.by_kind("entry_point") if e["detector"] == DET and e.get("protocol") == "http"})
    for ch in chains:
        types = [t for rx, ts in AUTH_MECHANISMS if re.search(rx, ch["body"]) for t in ts]
        if "oauth2ResourceServer" not in ch["body"]:
            types = [t for t in types if t not in AUTH_MECHANISMS[0][1] + AUTH_MECHANISMS[1][1]]
        # the chain's own requests: its securityMatcher, less those an earlier chain takes
        sel = dict(routes=[("ANY", pt) for pt in ch["scope"]] or [("ANY", "/**")], except_routes=list(ch.get("taken", ()))) \
            if ch["scope"] or ch.get("taken") else {}
        for f, sym, line in _auth_beans(idx, repo, list(dict.fromkeys(types))):
            for ef in ep_files:
                if mod(ef) == mod(ch["sf"].path):
                    facts.add("route_hook", DET, _ev(idx.files[f], line), file=ef, ref=sym, fn_file=f, scope="use", authenticated_only=True, **sel)
        pm = re.search(r"\bprotectedResourceMetadata\s*\(", ch["body"])
        if pm and "oauth2ResourceServer" in ch["body"] and (ch["sf"].path, "<spring-security>") not in repo.variants:
            repo.variants.add((ch["sf"].path, "<spring-security>"))
            # OAuth2ProtectedResourceMetadataFilter answers the RFC 9728 metadata request ahead of the authorization rules
            sf = ch["sf"]
            line = sf.line_of_offset(ch["offset"] + pm.start())
            facts.add("router", DET, _ev(sf, line), file=sf.path, local="<spring-security>", own_prefix="", root=True)
            facts.add("entry_point", DET, _ev(sf, line), file=sf.path, protocol="http", method="GET", path="/.well-known/oauth-protected-resource", router="<spring-security>",
                      route_controls=[], handler_scope="provided", provided_by="spring-security-oauth2-resource-server", infrastructure=True, anonymous=True,
                      **({"conditional": True} if ch["cond"] else {}))


def _emit_chain(sf, facts, ch, taken, shadowed):
    body, off, cond_chain = ch["body"], ch["offset"], ch["cond"] or shadowed
    scope = [("ANY", pt) for pt in ch["scope"]] if ch["scope"] else [("ANY", "/**")]
    rules = list(re.finditer(SEC_RULE_RX, body))
    if rules:
        earlier = list(taken)
        for r in rules:                       # first matching rule wins, as in Spring Security
            if r.group(3) is None:
                args = r.group(1)
                meth = re.match(r"\s*HttpMethod\.(\w+)", args)
                pats = re.findall(r"\"([^\"]*)\"", args) or [pt for _m, pt in scope]
                routes = [(meth.group(1) if meth else "ANY", pt) for pt in pats]
                verdict = r.group(2)
            else:
                routes, verdict = list(scope), r.group(3)
            kind = "authn" if verdict in ("authenticated", "fullyAuthenticated") else "authz" if verdict in ("hasRole", "hasAnyRole", "hasAuthority", "hasAnyAuthority", "access", "denyAll") else None
            if kind:
                facts.add("control", DET, _ev(sf, sf.line_of_offset(off + r.start())), file=sf.path, control_kind=kind, scope="service",
                          name=f"Spring Security {verdict}({', '.join(p for _m, p in routes)})"[:60], routes=routes, except_routes=list(earlier), **({"conditional": True} if cond_chain else {}))
            earlier += routes
    elif re.search(r"\.authenticated\(\)|hasRole|hasAuthority|hasAnyRole", body):
        # rules the matcher parser could not read: role checks are authorization, authenticated() is authentication
        ln = sf.line_of_offset(off + (re.search(CHAIN_DSL_RX, body) or re.search(r"\.authenticated\(\)|hasRole|hasAuthority|hasAnyRole", body)).start())
        sel = dict(routes=scope, except_routes=list(taken)) if ch["scope"] or taken else {}
        if re.search(r"hasRole|hasAnyRole|hasAuthority|hasAnyAuthority", body):
            facts.add("control", DET, _ev(sf, ln), file=sf.path, control_kind="authz", name="Spring Security filter chain (roles)", scope="service", conditional=cond_chain or bool(re.search(r"permitAll\(\)", body)), **sel)
        if re.search(r"\.(authenticated|fullyAuthenticated)\(\)", body):
            facts.add("control", DET, _ev(sf, ln), file=sf.path, control_kind="authn", name="Spring Security filter chain", scope="service", conditional=cond_chain or bool(re.search(r"permitAll\(\)", body)), **sel)


def _controllers(idx, sf, facts, repo):
    text, lines = sf.text, sf.lines
    C = idx.classes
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
                class_prefix[cls] = repo.path(facts, sf, line_no, _paths(mm.group(2))[0])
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
                mappings.append((verbs, [repo.path(facts, sf, line_no, pth) for pth in _paths(mm.group(2))]))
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
            if re.search(r"@Schedule[ds]\b", btxt) and repo.scheduling and repo.is_bean(sf.path, cls):
                # a @Scheduled method of a bean runs on its own trigger once @EnableScheduling is on
                cond = repo.scheduling == "conditional" or (sf.path, cls) in repo.uncertain
                facts.add("entry_point", DET, _ev(sf, line_no, i + 1), file=sf.path, protocol="in_process", method="TASK", path=method, router="<tasks>",
                          handler_file=sf.path, handler_symbol=f"{cls}.{method}", **({"conditional": True} if cond else {}))
        i += 1
    for cls in sorted(class_prefix):
        info = C.classes.get((sf.path, cls))
        facts.add("router", DET, _ev(sf, info["start"] if info else 1), file=sf.path, local=cls, own_prefix=class_prefix[cls], root=True)
        for kind, name, ln, _fam in class_controls.get(cls, []):
            facts.add("control", DET, _ev(sf, ln), file=sf.path, control_kind=kind, name=name, scope="router", router=cls, ordered=False, **repo.sec_cond(name, text))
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
            cids = [facts.add("control", DET, _ev(sf, line_no), file=sf.path, control_kind=k, name=nm, scope="route", **repo.sec_cond(nm, text)) for k, nm in tctl]
            router = _router_for(idx, repo, facts, rfile, rcls, topened, cctl)
            extra = {"router_file": rfile} if rfile != sf.path else {}
            # a controller whose @Profile / @ConditionalOnProperty is false or undecided under the files: the route is
            # kept (the files' profile is not the last word on a deployment) and marked as conditionally registered
            if {(rfile, rcls), (sf.path, cls)} & (repo.inactive | repo.uncertain):
                extra["conditional"] = True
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
    ambiguous = set()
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
        # one logical statement: a receiver alone at the end of the line and the call on the next line
        # (`userRepository\n    .findById(id)`, fluent chains); calls are kept only when they start on this line
        l0, joined = l, 0
        if re.search(r"\w\s*$", l):
            # every following line of the chain (builder\n .getObject()\n .authenticate(t))
            while i + joined < len(lines) and joined < 8 and lines[i + joined].lstrip().startswith(".") and not lines[i + joined].lstrip().startswith(".."):
                l, joined = l + " " + lines[i + joined].strip(), joined + 1
        # receiver.method(...) and the method reference receiver::method (.map(repository::save)), which calls it
        for m in [x for x in re.finditer(r"(?:this\.)?\b(\w+)\s*(?:\.\s*(\w+)\s*\(|::\s*(\w+)\b)", l) if x.start() < len(l0)]:
            recv, meth, ref = m.group(1), m.group(2) or m.group(3), m.group(3) is not None
            if ref and cls and recv == "this":      # this::method calls a method of the class (the call graph sees no call)
                facts.add("call_edge", DET, _ev(sf, i), file=sf.path, line=i, target_file=sf.path, target_symbol=f"{cls}.{meth}")
            ft = C.field_type(sf.path, cls, recv) if cls else None
            if recv == "this" and not ref and cls in repo.repos and (sf.path, cls) in repo.ifaces:
                ft = (cls, None)                    # a default method of a repository calls the repository's own methods
            if ft and ft[0] in ("AuthenticationManager", "ReactiveAuthenticationManager", "AuthenticationManagerBuilder", "ProviderManager") and \
                    re.match(r"(?:this\s*\.\s*)?\w+(?:\s*\.\s*getObject\s*\(\s*\))?\s*\.\s*authenticate\s*\(", l[m.start():]):
                # the framework's DaoAuthenticationProvider loads the user through the UserDetailsService bean; custom
                # AuthenticationProvider beans are asked in turn
                if "_auth_users" not in repo.__dict__:
                    repo._auth_users = _auth_beans(idx, repo, ["UserDetailsService", "ReactiveUserDetailsService", "AuthenticationProvider"])
                for bf, bsym, _bl in repo._auth_users:
                    facts.add("call_edge", DET, _ev(sf, i), file=sf.path, line=i, target_file=bf, target_symbol=bsym)
            if ref and ft and ft[0] not in repo.repos and ft[0] not in repo.mappers and ft[0] not in repo.domain:
                tf = idx.type_file(sf, ft[0])
                if tf:                              # field::method on an application bean
                    facts.add("call_edge", DET, _ev(sf, i), file=sf.path, line=i, target_file=tf, target_symbol=f"{ft[0]}.{meth}")
            if meth == "send" and not ref and ((ft and ft[0] in ("JavaMailSender", "MailSender", "JavaMailSenderImpl")) or
                                               (recv == "Transport" and re.search(r"^import\s+(?:jakarta|javax)\.mail\.", text, re.M))):
                # the message goes to the SMTP server the mail sender is configured with (spring.mail.host)
                facts.add("outbound_call", DET, _ev(sf, i), file=sf.path, protocol="smtp", operation="send", sdk_service="SMTP mail relay", host=None, entity_kind="system",
                          package="org.springframework.mail" if ft else "jakarta.mail")
                continue
            if not ft:
                continue
            ftype = repo.repo_type(ft)                 # a domain interface served by a Spring Data repository proxy
            if ftype is None:
                if (i, recv) not in ambiguous:
                    ambiguous.add((i, recv))
                    facts.add("unresolved", DET, _ev(sf, i), file=sf.path, detail=f"{ft[0]} is implemented by several beans (Spring Data repositories or classes) and the type of '{recv}' does not select one; the table of {recv}.{meth}() is unknown")
                continue
            if ftype in repo.repos:
                ent = repo.repos[ftype]
                custom = False
                for ff, fc in repo.fragments.get(ftype, ()):     # a custom implementation of the method runs instead
                    finfo = C.classes.get((ff, fc))
                    fsf = idx.files.get(ff)
                    fbody = "\n".join(fsf.lines[finfo["start"]:finfo["end"]]) if finfo and fsf else ""
                    if fbody and re.search(r"[\w>\]]\s+" + re.escape(meth) + r"\s*\(", fbody):
                        facts.add("call_edge", DET, _ev(sf, i), file=sf.path, line=i, target_file=ff, target_symbol=f"{fc}.{meth}")
                        # a declaration of the method, its return type and name possibly on separate lines
                        custom = custom or any(d.group(1) == meth for d in _METHOD_DECL_ML_RX.finditer(fbody))
                # Spring Data runs the custom implementation in place of a derived query: the stores the call touches
                # are whatever that method does, reached through the edge, not the repository's entity table
                if custom:
                    continue
                # a default method of the repository interface: its body decides what is read or written
                dflt = next((r for r in [ftype] + [b for b, _g in C.classes.get((idx.type_file(sf, ftype) or "", ftype), {}).get("bases", ())]
                             if meth in repo.repo_defaults.get(r, ())), None)
                if dflt:
                    tf = idx.type_file(sf, dflt) or (sf.path if dflt == cls else None)
                    if tf:
                        facts.add("call_edge", DET, _ev(sf, i), file=sf.path, line=i, target_file=tf, target_symbol=f"{dflt}.{meth}")
                        continue
                op = repo.repo_ops.get((ftype, meth)) or ("read" if re.match(r"(find|get|read|query|count|exists|search|stream|load|fetch)", meth) else "write")
                tech = "mongodb" if repo.entities.get(ent, (0, 0, 0, 0, "sql"))[4] == "mongodb" else repo.tech
                facts.add("store_access", DET, _ev(sf, i), file=sf.path, technology=tech, operation=op, logical_name=repo.table(ent), method=meth)
                # a count or existence query returns no entity, so nothing is fetched along with it
                for rt in (() if re.match(r"(count|exists)", meth) else repo.related(ent, op == "write")):
                    facts.add("store_access", DET, _ev(sf, i), file=sf.path, technology=tech, operation=op, logical_name=rt, method=meth, via="jpa_relation")
                for rt in repo.repo_joins.get((ftype, meth), ()):     # join fetch / @EntityGraph: loaded with the entity
                    facts.add("store_access", DET, _ev(sf, i), file=sf.path, technology=tech, operation="read", logical_name=rt, method=meth, via="jpa_relation")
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
                rest = "()" if ref else l[m.end() - 1:]
                if meth in ("createQuery", "createNativeQuery"):
                    # the query string decides: native SQL names a table, JPQL / HQL an entity class
                    lit = re.match(r"\(\s*\"((?:[^\"\\]|\\.)*)\"", rest + " " + (lines[i + joined].strip() if i + joined < len(lines) and rest.strip() == "(" else ""))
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
                    # join fetch of a JPQL select: the joined relations are loaded with the entity
                    for rt in (repo.jpql_joins(lit.group(1)) if lit and op == "read" and meth == "createQuery" else ()):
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
        l = l0
        m = re.search(r"ManagedChannelBuilder\.(?:forAddress\(\s*([^,]+),|forTarget\(\s*([^)]+)\))", l)
        if m:
            arg = (m.group(1) or m.group(2) or "").strip()
            host = arg.strip('"').split(":")[0] if arg.startswith('"') else None
            if host is None:
                getenv = r"System\.getenv(?:\(\s*|\(\s*\)\s*\.getOrDefault\(\s*)\"([A-Z0-9_]+"
                env = re.match(r"^\w+$", arg) and re.search(r"\b(?:String\s+)?" + re.escape(arg) + r"\s*=\s*(?:Objects\.requireNonNullElse\(\s*)?" + getenv + r")\"", text)
                # an address variable of the file, only when the argument has no visible value of its own: a variable
                # assigned from something else (props.getBillingTarget()) is that something, not another env var
                # also a field or parameter declared with its own binding (@Value("${x}") String target, a constructor
                # argument): its value comes from there, not from another variable of the file
                assigned = re.match(r"^\w+$", arg) and (re.search(r"(?<![\w.])" + re.escape(arg) + r"\s*=(?!=)", text) or
                                                       re.search(r"\b[A-Z][\w.]*(?:<[^<>;()]*>)?\s+" + re.escape(arg) + r"\s*[,);]", text))
                env = env or (not assigned and re.search(getenv + r"(?:_ADDR|_HOST|_URL|_ENDPOINT|_TARGET))\"", text))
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
