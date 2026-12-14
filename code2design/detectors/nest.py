"""TypeScript class/decorator frameworks: NestJS controllers, guards, middleware consumers and
global prefix; TypeORM entities and repositories; @nestjs/mongoose models; Prisma services.
Coverage statement: decorators with literal paths; guards and middleware are classified by name."""
import re
from ..model import classify_control, evidence, join_path
from ..index import walk, JS_LANGS
from .common import host_of_url, is_local, effective_table
from .js import READ_OPS, WRITE_OPS

DET = "nest@0.5"
ROUTE_DECO_RX = re.compile(r"@(Get|Post|Put|Patch|Delete|All|Head|Options)\(\s*(?:\[?\s*['\"`]([^'\"`]*)['\"`][^)]*)?\)")
METHOD_SIG_RX = re.compile(r"^\s*(?:public\s+|private\s+|protected\s+|static\s+|async\s+)*(\w+)\s*(?:<[^>]*>)?\s*\(")
ORM_READ = READ_OPS | {"findOneBy", "findBy", "findAndCount", "findOneOrFail", "createQueryBuilder", "exist", "existsBy", "countBy", "findByIds", "findOneById", "getMany", "getOne", "populate", "lean"}
ORM_WRITE = (WRITE_OPS | {"softDelete", "softRemove", "restore", "increment", "decrement", "clear", "persist", "persistAndFlush", "flush"}) - {"send", "publish", "run"}
SQL_TYPE_RX = re.compile(r"\btype\s*:\s*['\"](postgres|mysql|mariadb|sqlite|better-sqlite3|mssql|mongodb|cockroachdb)['\"]")
TYPE_TECH = {"postgres": "postgres", "cockroachdb": "postgres", "mysql": "mysql", "mariadb": "mysql", "sqlite": "sqlite", "better-sqlite3": "sqlite", "mssql": "mssql", "mongodb": "mongodb"}


MSG_ANY_RX = re.compile(r"@(MessagePattern|EventPattern|SubscribeMessage|Process|RabbitSubscribe|RabbitRPC|SqsMessageHandler)\s*\(")
GUARDS_RX = r"@UseGuards\(((?:[^()]|\((?:[^()]|\([^()]*\))*\))*)\)"


def _ev(sf, start, end=None, symbol=None):
    return evidence(sf, start, end, DET, symbol)


def _repo_tech(idx):
    """Engine named by a TypeORM configuration anywhere in the repo, else 'sql'."""
    hits = set()
    for sf in idx.files.values():
        if sf.lang in JS_LANGS and ("typeorm" in sf.text or "TypeOrm" in sf.text):
            hits |= {TYPE_TECH[m.group(1)] for m in SQL_TYPE_RX.finditer(sf.text)}
    import os
    for rel in idx.config_files:
        if os.path.basename(rel).startswith("ormconfig"):
            try:
                hits |= {TYPE_TECH[m.group(1)] for m in re.finditer(r"\"type\"\s*:\s*\"(\w[\w-]*)\"", open(os.path.join(idx.root, rel), encoding="utf-8", errors="replace").read()) if m.group(1) in TYPE_TECH}
            except OSError:
                pass
    return sorted(hits)[0] if len(hits) == 1 else "sql"


ENTITY_RX = re.compile(r"@Entity\(\s*(?:['\"`](\w+)['\"`]|\{[^}]*name\s*:\s*['\"`](\w+)['\"`][^}]*\})?[^)]*\)\s*(?:@\w+\([^)]*\)\s*)*(?:export\s+)?(?:default\s+)?(?:abstract\s+)?class\s+(\w+)")


def _entity_files(idx):
    return [sf for sf in idx.files.values() if sf.lang in ("typescript", "tsx") and not sf.is_test]


def typeorm_model(idx):
    """(engine, {entity class: table}) for the repository; the table is the @Entity name, else TypeORM's
    default naming (snake_case of the class name). Shared with the JS detector."""
    if not hasattr(idx, "_typeorm_model"):
        entities = {}
        for sf in _entity_files(idx):
            if "@Entity" in sf.text:
                for m in ENTITY_RX.finditer(sf.text):
                    entities[m.group(3)] = effective_table("typeorm", m.group(3), m.group(1) or m.group(2))
        idx._typeorm_model = (_repo_tech(idx), entities)
    return idx._typeorm_model


def run(idx, facts):
    files = _entity_files(idx)
    if not any("@nestjs/" in sf.text or "typeorm" in sf.text or "@Entity" in sf.text for sf in files):
        return
    tech, entities = typeorm_model(idx)
    for sf in files:
        for m in ENTITY_RX.finditer(sf.text):
            cls = m.group(3)
            logical = entities[cls]
            line = sf.line_of_offset(m.start())
            cinfo = idx.classes.classes.get((sf.path, cls))
            end = cinfo["end"] if cinfo else line
            body = "\n".join(sf.lines[line - 1:end])
            fields = [{"name": f.group(1), "type": f.group(2)[:30]} for f in re.finditer(r"@(?:Column|PrimaryGeneratedColumn|PrimaryColumn|CreateDateColumn|UpdateDateColumn)\([^)]*\)\s*(?:@\w+\([^)]*\)\s*)*(\w+)\s*[?!]?\s*:\s*([\w\[\]<>| ]+)", body)]
            facts.add("store_access", DET, _ev(sf, line), file=sf.path, technology=tech, operation="model_definition", logical_name=logical)
            if fields:
                facts.add("schema", DET, _ev(sf, line, end), file=sf.path, name=logical, fields=fields, schema_kind="model")
            for r in re.finditer(r"@(?:OneToMany|ManyToOne|OneToOne|ManyToMany)\(\s*(?:\(\s*\w*\s*\)|\w+)\s*=>\s*(\w+)[^@{}]*\{[^{}]*\beager\s*:\s*true", body):
                if r.group(1) in entities:
                    facts.add("store_relation", DET, _ev(sf, line + body[:r.start()].count("\n")), file=sf.path, source=logical, target=entities[r.group(1)], load="eager")
    for sf in files:
        _file(idx, sf, facts, tech, entities)
    _upload_stores(idx, facts)
    _unselected(idx, facts)


ROUTE_NAME_RX = re.compile(r"^@(Get|Post|Put|Patch|Delete|All|Head|Options)\s*\(")
MSG_DECO_RX = re.compile(r"^@(MessagePattern|EventPattern|SubscribeMessage|Process|RabbitSubscribe|RabbitRPC|SqsMessageHandler)\s*\(")
LIB_PUBLIC = ("Public", "IsPublic", "PublicRoute", "SkipAuth", "NoAuth", "AllowAnonymous", "Anonymous", "Unprotected")
PUBLIC_KEY_RX = re.compile(r"^(is_?public|public|public_?route|is_?public_?route|skip_?auth|no_?auth|allow_?anon(ymous)?|unprotected|anonymous|is_?anonymous)(_?key)?$", re.I)


def _public_like(token):
    t = (token or "").strip("'\"` ")
    return bool(PUBLIC_KEY_RX.match(t)) and not re.match(r"^public_?key$", t, re.I)


def _ts_files(idx):
    return [sf for sf in sorted(idx.files.values(), key=lambda s: s.path) if sf.lang in ("typescript", "tsx") and not sf.is_test]


def _key_is_public(idx, sf, token):
    """A SetMetadata / reflector key: a public-like literal, or a constant whose name or value is public-like."""
    token = (token or "").strip()
    if _public_like(token):
        return True
    if re.match(r"^[A-Za-z_]\w*$", token):
        mod_vals = re.search(r"\b" + re.escape(token) + r"\s*=\s*['\"`]([^'\"`]+)['\"`]", "\n".join(s.text for s in _ts_files(idx) if token in s.text))
        return bool(mod_vals and _public_like(mod_vals.group(1)))
    return False


def _public_model(idx):
    """Repo-wide public-route model: decorator names that mark a route public (library names, project
    decorators built on SetMetadata(<public key>, true) or Reflector.createDecorator, and applyDecorators
    composites of those); guard classes -> 'reads' (honours the marker), 'ignores' or 'unknown'; global guards."""
    if hasattr(idx, "_nest_public"):
        return idx._nest_public
    markers, defs = set(LIB_PUBLIC), {}
    from .js import _Module
    for sf in _ts_files(idx):
        if "SetMetadata" not in sf.text and "applyDecorators" not in sf.text and "createDecorator" not in sf.text:
            continue
        for name, node in _Module(sf).decls.items():
            if node is not None:
                defs[name] = (sf, sf.node_text(node))
    for name, (sf, t) in sorted(defs.items()):
        m = re.search(r"SetMetadata\(\s*([\w'\"`]+)\s*,\s*true\s*\)", t)
        if (m and (_key_is_public(idx, sf, m.group(1)) or _public_like(name))) or ("createDecorator" in t and _public_like(name)):
            markers.add(name)
    changed = True
    while changed:
        changed = False
        for name, (sf, t) in sorted(defs.items()):
            if name not in markers and "applyDecorators" in t and any(re.search(r"\b" + re.escape(mk) + r"\s*\(", t) for mk in markers):
                markers.add(name); changed = True
    guards = {}
    for sf in _ts_files(idx):
        for m in re.finditer(r"\bclass\s+(\w+)\s*(?:extends\s+([\w.]+(?:\([^)]*\))?))?\s*(?:implements\s+[\w,\s<>]+)?\{", sf.text):
            cls, base = m.group(1), m.group(2) or ""
            if not (cls.endswith("Guard") or "CanActivate" in sf.text[m.start():m.end()] or base.startswith("AuthGuard")):
                continue
            cinfo = idx.classes.classes.get((sf.path, cls))
            body = "\n".join(sf.lines[sf.line_of_offset(m.start()) - 1:(cinfo["end"] if cinfo else len(sf.lines))])
            reads = [k for k in re.findall(r"(?:getAllAndOverride|getAllAndMerge|getMetadata|reflector\.get|\.get)\s*(?:<[^>]*>)?\(\s*([\w'\"`]+)", body) if _key_is_public(idx, sf, k)]
            injects = bool(re.search(r"constructor\s*\(\s*(?:@\w+\([^)]*\)\s*)?(?:private|public|protected|readonly)", body))
            if reads:
                guards[cls] = "reads"
            elif "Reflector" in body or ("canActivate" in body and injects):
                guards[cls] = "unknown"          # injects a reflector or a helper that may read the marker
            else:
                guards[cls] = "ignores"          # passport AuthGuard subclass or a self-contained check
    glob = set()
    for sf in _ts_files(idx):
        glob |= set(re.findall(r"provide\s*:\s*APP_GUARD\s*,\s*useClass\s*:\s*(\w+)", sf.text))
        glob |= set(re.findall(r"\.useGlobalGuards\(\s*new\s+(\w+)", sf.text))
    idx._nest_public = (markers, guards, sorted(glob))
    return idx._nest_public


def _is_public(idx, sf, block, markers):
    for name in re.findall(r"@(\w+)\s*\(", block):
        if name in markers:
            return True
    return any(_key_is_public(idx, sf, k) for k in re.findall(r"@SetMetadata\(\s*([\w'\"`]+)\s*,\s*true", block))


def _guard_names(args):
    return re.findall(r"\b([A-Z]\w*)\b", args)


def _versioning(idx):
    """URI versioning configured with app.enableVersioning(...): (prefix, default version or None), or None."""
    if not hasattr(idx, "_nest_versioning"):
        idx._nest_versioning = None
        for sf in _ts_files(idx):
            m = re.search(r"\.enableVersioning\(\s*(\{[^)]*\})?\s*\)", sf.text)
            if not m:
                continue
            opts = m.group(1) or ""
            t = re.search(r"type\s*:\s*VersioningType\.(\w+)", opts)
            if t and t.group(1) != "URI":
                continue
            pfx = re.search(r"prefix\s*:\s*(?:['\"`]([^'\"`]*)['\"`]|false)", opts)
            dv = re.search(r"defaultVersion\s*:\s*(?:\[\s*)?['\"`]([^'\"`]+)['\"`]", opts)
            idx._nest_versioning = ((pfx.group(1) if pfx and pfx.group(1) is not None else ("" if pfx else "v")), dv.group(1) if dv else None)
    return idx._nest_versioning


def _class_nodes(sf):
    """(class node, [decorator nodes]) for every class, with decorators written before `export`."""
    out = []
    for n in walk(sf.tree.root_node):
        if n.type not in ("class_declaration", "abstract_class_declaration", "class"):
            continue
        decos = [c for c in n.children if c.type == "decorator"]
        if n.parent is not None and n.parent.type == "export_statement":
            decos = [c for c in n.parent.children if c.type == "decorator"] + decos
        out.append((n, decos))
    return out


def _methods(cls_node):
    """(decorators, method node) for each decorated method of a class body; comments are skipped."""
    body = cls_node.child_by_field_name("body")
    pending = []
    for c in (body.named_children if body is not None else []):
        if c.type == "decorator":
            pending.append(c); continue
        if c.type == "comment":
            continue
        if c.type == "method_definition":
            own = [d for d in c.children if d.type == "decorator"]
            if pending or own:
                yield pending + own, c
        pending = []


def _deco_args(deco):
    call = next((c for c in deco.named_children if c.type == "call_expression"), None)
    a = call.child_by_field_name("arguments") if call is not None else None
    return [c for c in a.named_children if c.type != "comment"] if a is not None else []


def _paths_of(idx, sf, args, facts, where):
    """Static strings of a decorator's path argument ([''] when absent); a placeholder segment plus an
    unresolved fact when it is not static."""
    from .js import _static_strings
    if not args:
        return [""]
    a0 = args[0]
    if a0.type == "object":
        return None
    v = _static_strings(idx, sf, a0)
    if v is None:
        expr = re.sub(r"\W+", "_", sf.node_text(a0)).strip("_")[:30]
        facts.add("unresolved", DET, _ev(sf, sf.line(a0)), file=sf.path, detail=f"{where} at {sf.path}:{sf.line(a0)} has a non-literal path ({sf.node_text(a0)[:40]}); it is shown as {{?{expr}}}")
        return ["{?" + expr + "}"]
    return v


def _controllers(idx, sf, facts):
    """NestJS controllers from the syntax tree: every class with @Controller, every decorated method,
    multi-line decorators and comments included. Returns False when the file must use the line scanner."""
    from .js import _static_strings
    classes = _class_nodes(sf)
    if any(c.has_error for c, _d in classes):
        return False
    markers, guards, global_guards = _public_model(idx)
    versioning = _versioning(idx)
    for cnode, decos in classes:
        ctrl = next((d for d in decos if re.match(r"^@Controller\s*\(", sf.node_text(d))), None)
        name_node = cnode.child_by_field_name("name")
        if ctrl is None or name_node is None:
            continue
        cls = sf.node_text(name_node)
        cline = sf.line(ctrl)
        args = _deco_args(ctrl)
        cversions = None
        if args and args[0].type == "object":
            from .js import _obj_entries
            e = _obj_entries(sf, args[0])
            prefixes = _paths_of(idx, sf, [e["path"]], facts, f"@Controller of {cls}") if "path" in e else [""]
            if "version" in e:
                cversions = [""] if sf.node_text(e["version"]) == "VERSION_NEUTRAL" else _static_strings(idx, sf, e["version"])
        else:
            prefixes = _paths_of(idx, sf, args, facts, f"@Controller of {cls}")
        fold = versioning is not None or len(prefixes) > 1
        facts.add("router", DET, _ev(sf, cline), file=sf.path, local=cls, own_prefix="" if fold else prefixes[0], root=True)
        class_text = "\n".join(sf.node_text(d) for d in decos)
        class_guards = []
        for g in re.finditer(GUARDS_RX, class_text):
            for guard in _guard_names(g.group(1)):
                kind = classify_control(guard)
                if kind:
                    class_guards.append(guard)
                    facts.add("control", DET, _ev(sf, cline), file=sf.path, control_kind=kind, name=guard, scope="router", router=cls, ordered=False)
        class_public = _is_public(idx, sf, class_text, markers)
        for mdecos, meth in _methods(cnode):
            routes = [d for d in mdecos if ROUTE_NAME_RX.match(sf.node_text(d))]
            if not routes:
                continue
            block = "\n".join(sf.node_text(d) for d in mdecos)
            mname = meth.child_by_field_name("name")
            handler = f"{cls}.{sf.node_text(mname)}" if mname is not None else f"{cls}.<anon>"
            i = sf.line(routes[0])
            controls, route_guards = [], []
            for g in re.finditer(GUARDS_RX + r"|@(Roles|Auth|Throttle|UsePipes)\(", block):
                names = _guard_names(g.group(1)) if g.group(1) else [g.group(2)]
                for guard in names:
                    kind = classify_control(guard) or ("authz" if guard == "Roles" else None)
                    if kind:
                        route_guards.append(guard)
                        controls.append(facts.add("control", DET, _ev(sf, i), file=sf.path, control_kind=kind, name=guard, scope="route"))
            extra = {}
            if class_public or _is_public(idx, sf, block, markers):
                extra = _public_attrs(idx, sf, i, guards, global_guards, class_guards + route_guards, facts, handler)
            mv = re.search(r"@Version\(\s*(\[[^\]]*\]|['\"`][^'\"`]*['\"`]|VERSION_NEUTRAL)", block)
            versions = None
            if mv:
                versions = [""] if mv.group(1) == "VERSION_NEUTRAL" else re.findall(r"['\"`]([^'\"`]*)['\"`]", mv.group(1))
            versions = versions or cversions or ([versioning[1]] if versioning and versioning[1] else [""])
            for rd in routes:
                verb = ROUTE_NAME_RX.match(sf.node_text(rd)).group(1).upper().replace("ALL", "ANY")
                paths = _paths_of(idx, sf, _deco_args(rd), facts, f"@{verb.title()} of {handler}") or [""]
                for pre in prefixes:
                    for ver in (versions if versioning else [""]):
                        seg = (versioning[0] + ver) if versioning and ver else ""
                        for p in paths:
                            full = join_path(seg, pre, p) if fold else p
                            facts.add("entry_point", DET, _ev(sf, sf.line(rd), max(sf.line(rd), sf.line(meth))), file=sf.path, protocol="http", method=verb, path=full if fold else p,
                                      router=cls, route_controls=controls, handler_file=sf.path, handler_symbol=handler,
                                      **({"version_segment": seg} if fold and seg else {}), **extra)
    return True


def _public_attrs(idx, sf, line, guards, global_guards, local_guards, facts, handler):
    """A route marked public bypasses the guards that read the marker (and, failing toward exposure, guards
    whose behaviour is not known); guards that provably ignore it still apply."""
    def status(g):
        if g in guards:
            return guards[g]
        return "ignores" if g in ("AuthGuard",) else "unknown"     # @nestjs/passport AuthGuard never reads it
    cands = sorted({g for g in list(global_guards) + list(local_guards) if classify_control(g) in ("authn", "authz")})
    bypass = [g for g in cands if status(g) in ("reads", "unknown")]
    kept = [g for g in cands if status(g) == "ignores"]
    if not bypass:
        facts.add("unresolved", DET, _ev(sf, line), file=sf.path, detail=f"{handler} is marked public, but no guard that reads the public marker was found; its guards still apply")
        return {}
    out = {"bypasses": bypass}
    if not kept:
        out["anonymous"] = True
    if any(status(g) == "unknown" for g in bypass):
        facts.add("unresolved", DET, _ev(sf, line), file=sf.path,
                  detail=f"{handler} is marked public; guard(s) {', '.join(g for g in bypass if status(g) == 'unknown')} were not shown to read the marker and are assumed bypassed")
    return out


def _consumers(idx, sf, facts):
    """Message, event and WebSocket handlers: @MessagePattern, @EventPattern, @SubscribeMessage, @Process
    (Bull, under @Processor), @RabbitSubscribe/@RabbitRPC, @SqsMessageHandler, in any class."""
    from .js import _static_strings
    transports = sorted(set(re.findall(r"Transport\.(KAFKA|RMQ|REDIS|NATS|MQTT|GRPC|TCP)", "\n".join(s.text for s in _ts_files(idx) if "Transport." in s.text))))
    tproto = {"KAFKA": "kafka", "RMQ": "amqp", "REDIS": "redis", "NATS": "pubsub", "MQTT": "pubsub", "TCP": "unknown"}
    for cnode, decos in _class_nodes(sf):
        name_node = cnode.child_by_field_name("name")
        if name_node is None:
            continue
        cls = sf.node_text(name_node)
        cdeco = "\n".join(sf.node_text(d) for d in decos)
        queue = re.search(r"@Processor\(\s*['\"`]([^'\"`]+)['\"`]", cdeco)
        for mdecos, meth in _methods(cnode):
            for d in mdecos:
                m = MSG_DECO_RX.match(sf.node_text(d))
                if not m:
                    continue
                kind = m.group(1)
                a = _deco_args(d)
                vals = _static_strings(idx, sf, a[0]) if a and a[0].type != "object" else None
                if a and a[0].type == "object":
                    from .js import _obj_entries
                    e = _obj_entries(sf, a[0])
                    k = e.get("queue") or e.get("routingKey") or e.get("cmd") or e.get("name")
                    vals = _static_strings(idx, sf, k) if k is not None else None
                name = (vals or [sf.node_text(a[0])[:40] if a else kind])[0]
                if kind == "SubscribeMessage":
                    proto, method = "websocket", "WS"
                elif kind == "Process":
                    proto, method = "redis", "CONSUME"
                    name = f"{queue.group(1)}:{name}" if queue and a else (queue.group(1) if queue else name)
                elif kind in ("RabbitSubscribe", "RabbitRPC"):
                    proto, method = "amqp", "CONSUME"
                elif kind == "SqsMessageHandler":
                    proto, method = "sqs", "CONSUME"
                else:
                    proto, method = (tproto.get(transports[0], "unknown") if len(transports) == 1 else "unknown"), "CONSUME"
                    if proto == "unknown":
                        facts.add("unresolved", DET, _ev(sf, sf.line(d)), file=sf.path, detail=f"@{kind}('{name}') in {cls}: the microservice transport is not one configured Transport, so the protocol is unknown")
                mname = meth.child_by_field_name("name")
                facts.add("entry_point", DET, _ev(sf, sf.line(d), max(sf.line(d), sf.line(meth))), file=sf.path, protocol=proto, method=method, path=name,
                          router="<consumers>", route_controls=[], handler_file=sf.path, handler_symbol=f"{cls}.{sf.node_text(mname) if mname is not None else '<anon>'}")


def _controllers_by_lines(idx, sf, facts, text, lines):
    """Fallback for a file with syntax errors: decorators delimited line by line."""
    for m in re.finditer(r"@Controller\(\s*(?:['\"`]([^'\"`]*)['\"`]|\{[^}]*path\s*:\s*['\"`]([^'\"`]*)['\"`][^}]*\})?\s*\)\s*((?:@\w+\([^)]*(?:\([^)]*\)[^)]*)*\)\s*)*)(?:export\s+)?(?:default\s+)?class\s+(\w+)", text):
        cls = m.group(4); prefix = m.group(1) or m.group(2) or ""
        cline = sf.line_of_offset(m.start())
        facts.add("router", DET, _ev(sf, cline), file=sf.path, local=cls, own_prefix=prefix, root=True)
        pre = text[max(0, m.start() - 300):m.start()]
        class_decos = m.group(3) + " ".join([x.group(0) for x in re.finditer(GUARDS_RX, pre.split("}")[-1])])
        for g in re.finditer(GUARDS_RX, class_decos):
            for guard in re.findall(r"\b([A-Z]\w*)\b", g.group(1)):
                kind = classify_control(guard)
                if kind:
                    facts.add("control", DET, _ev(sf, cline), file=sf.path, control_kind=kind, name=guard, scope="router", router=cls, ordered=False)
        cinfo = idx.classes.classes.get((sf.path, cls))
        cend = cinfo["end"] if cinfo else len(lines)
        i = cline
        while i <= cend:
            line = lines[i - 1]
            rm = ROUTE_DECO_RX.search(line)
            if not rm:
                i += 1; continue
            # decorator block: contiguous decorator lines above and below the route decorator
            top = i
            while top - 1 >= cline and lines[top - 2].strip().startswith("@"):
                top -= 1
            j = i + 1
            while j <= cend and (lines[j - 1].strip().startswith("@") or not lines[j - 1].strip()):
                j += 1
            sig = METHOD_SIG_RX.match(lines[j - 1]) if j <= cend else None
            block = "\n".join(lines[top - 1:j - 1])
            controls = []
            for g in re.finditer(GUARDS_RX + r"|@(Roles|Auth|Throttle|UsePipes)\(", block):
                names = re.findall(r"\b([A-Z]\w*)\b", g.group(1)) if g.group(1) else [g.group(2)]
                for guard in names:
                    kind = classify_control(guard) or ("authz" if guard == "Roles" else None)
                    if kind:
                        controls.append(facts.add("control", DET, _ev(sf, i), file=sf.path, control_kind=kind, name=guard, scope="route"))
            if sig:
                facts.add("entry_point", DET, _ev(sf, i, j), file=sf.path, protocol="http", method=rm.group(1).upper().replace("ALL", "ANY"), path=rm.group(2) or "", router=cls,
                          route_controls=controls, handler_file=sf.path, handler_symbol=f"{cls}.{sig.group(1)}",
                          **({"anonymous": True} if re.search(r"@(Public|SkipAuth|AllowAnonymous|IsPublic|NoAuth)\(", block) else {}))
            i = j + 1


def _entity_logical(entities, type_name):
    if not type_name:
        return None
    return entities.get(type_name) or re.sub(r"(Entity|Model|Document)$", "", type_name)


# mongoose-legacy-pluralize (Mongoose's default `pluralize`): the first matching rule, uncountable words unchanged
_MONGOOSE_PLURAL = [(r"(m)an$", r"\1en"), (r"(pe)rson$", r"\1ople"), (r"(child)$", r"\1ren"), (r"^(ox)$", r"\1en"),
                    (r"(ax|test)is$", r"\1es"), (r"(octop|vir)us$", r"\1i"), (r"(alias|status)$", r"\1es"), (r"(bu)s$", r"\1ses"),
                    (r"(buffal|tomat|potat)o$", r"\1oes"), (r"([ti])um$", r"\1a"), (r"sis$", "ses"), (r"(?:([^f])fe|([lr])f)$", r"\1\2ves"),
                    (r"(hive)$", r"\1s"), (r"([^aeiouy]|qu)y$", r"\1ies"), (r"(x|ch|ss|sh)$", r"\1es"), (r"(matr|vert|ind)ix|ex$", r"\1ices"),
                    (r"([m|l])ouse$", r"\1ice"), (r"(kn|w|l)ife$", r"\1ives"), (r"(quiz)$", r"\1zes"), (r"s$", "s"), (r"([^a-z])$", r"\1"), (r"$", "s")]
_MONGOOSE_UNCOUNTABLE = {"advice", "energy", "excretion", "digestion", "cooperation", "health", "justice", "labour", "machinery", "equipment",
                         "information", "pollution", "sewage", "paper", "money", "species", "series", "rain", "rice", "fish", "sheep", "moose",
                         "deer", "news", "expertise", "status", "media"}


def _mongoose_pluralize(name):
    name = name.lower()
    if name in _MONGOOSE_UNCOUNTABLE:
        return name
    for rx, rep in _MONGOOSE_PLURAL:
        if re.search(rx, name, re.I):
            return re.sub(rx, rep, name, flags=re.I)
    return name


def _mongoose_model(idx, sf, cls, field, generic):
    """(model name, schema class) of the Mongoose model a class field holds: the name @InjectModel(<X>.name |
    '<name>') gives the constructor parameter (the name MongooseModule.forFeature registers), the schema class
    through forFeature's `schema` (SchemaFactory.createForClass(<Class>)); without @InjectModel, the `Model<T>`
    type argument, a `HydratedDocument<C>` / `C & Document` alias resolved to C."""
    name = None
    m = re.search(r"@InjectModel\(\s*(?:(\w+)\.name|['\"`]([^'\"`]+)['\"`])[^)]*\)\s*(?:(?:private|public|protected|readonly)\s+)*" + re.escape(field) + r"\s*[:?!]", sf.text)
    if m:
        name = m.group(1) or m.group(2)
        if m.group(1):
            return name, name
        for tsf in _ts_files(idx):
            if "forFeature" not in tsf.text:
                continue
            fm = re.search(r"\bname\s*:\s*['\"`]" + re.escape(name) + r"['\"`]\s*,\s*schema\s*:\s*(\w+)", tsf.text)
            if fm:
                for ssf in _ts_files(idx):
                    cm = re.search(r"\b" + re.escape(fm.group(1)) + r"\s*=\s*SchemaFactory\.createForClass\(\s*(\w+)", ssf.text)
                    if cm:
                        return name, cm.group(1)
        return name, None
    if not generic:
        return None, None
    for tsf in _ts_files(idx):
        am = re.search(r"\btype\s+" + re.escape(generic) + r"\s*=\s*(?:HydratedDocument\s*<\s*(\w+)|(\w+)\s*&\s*(?:mongoose\.)?Document\b|(?:mongoose\.)?Document\s*&\s*(\w+))", tsf.text)
        if am:
            c = am.group(1) or am.group(2) or am.group(3)
            return c, c
    if generic.endswith("Document") and generic != "Document":
        c = generic[:-len("Document")]
        return c, c
    return generic, generic


def _mongoose_collection(idx, schema_class, model_name=None):
    """The MongoDB collection of a @nestjs/mongoose model: `@Schema({ collection: '<name>' })` on the schema class,
    else Mongoose's default, the model name lower-cased and pluralised (mongoose-legacy-pluralize)."""
    model_name = model_name or schema_class
    if not model_name:
        return None
    if schema_class:
        for sf in _ts_files(idx):
            if "@Schema" in sf.text and schema_class in sf.text:
                m = re.search(r"@Schema\(\s*\{[^}]*\bcollection\s*:\s*['\"`]([^'\"`]+)['\"`][^)]*\)\s*(?:@\w+\([^)]*\)\s*)*(?:export\s+)?class\s+" + re.escape(schema_class) + r"\b", sf.text)
                if m:
                    return m.group(1)
    return _mongoose_pluralize(model_name)


def _file(idx, sf, facts, tech, entities):
    text, lines = sf.text, sf.lines
    # ---- application bootstrap
    if "NestFactory.create" in text:
        m = re.search(r"NestFactory\.create", text)
        facts.add("app", DET, _ev(sf, sf.line_of_offset(m.start())), file=sf.path, framework="nestjs")
        if ".setGlobalPrefix(" in text:
            _global_prefix(idx, sf, facts)
        for m in re.finditer(r"\.listen\(\s*([^,)]+)", text):
            facts.add("listener", DET, _ev(sf, sf.line_of_offset(m.start())), file=sf.path, port=m.group(1).strip()[:40], tls="httpsOptions" in text)
        for m in re.finditer(r"\.useGlobal(Guards|Pipes|Interceptors)\(\s*new\s+(\w+)", text):
            kind = classify_control(m.group(2)) or ("input_validation" if m.group(1) == "Pipes" else None)
            if kind:
                facts.add("control", DET, _ev(sf, sf.line_of_offset(m.start())), file=sf.path, control_kind=kind, name=m.group(2), scope="service")
        if re.search(r"enableCors\(\s*\)|origin:\s*(true|['\"]\*['\"])", text):
            m = re.search(r"enableCors\(", text)
            if m:
                facts.add("weakness", DET, _ev(sf, sf.line_of_offset(m.start())), file=sf.path, weakness_kind="permissive_cors", name="enableCors() with default or wildcard origin")
    for m in re.finditer(r"provide\s*:\s*APP_GUARD\s*,\s*useClass\s*:\s*(\w+)", text):
        kind = classify_control(m.group(1))
        if kind:
            facts.add("control", DET, _ev(sf, sf.line_of_offset(m.start())), file=sf.path, control_kind=kind, name=m.group(1), scope="service")
    # ---- middleware consumers: consumer.apply(A, B).forRoutes(...)
    for m in re.finditer(r"\.apply\(([^)]*)\)\s*(?:\.exclude\(([^;]*?)\)\s*)?\.forRoutes\(", text):
        start = m.end(); depth = 1; i = start
        while i < len(text) and depth:
            depth += text[i] == "("; depth -= text[i] == ")"; i += 1
        body = text[start:i - 1]
        routes = [(r.group(2) or "ANY", r.group(1)) for r in re.finditer(r"\{\s*path\s*:\s*['\"`]([^'\"`]*)['\"`]\s*,\s*method\s*:\s*RequestMethod\.(\w+)", body)]
        routes += [("ANY", r.group(1)) for r in re.finditer(r"(?<![:\w])['\"`]([^'\"`]*)['\"`](?!\s*,\s*method)", re.sub(r"\{[^}]*\}", "", body))]
        ctrls = [c for c in re.findall(r"\b([A-Z]\w*Controller)\b", body)]
        for mw in [x.strip() for x in m.group(1).split(",") if x.strip()]:
            kind = classify_control(mw)
            if kind:
                facts.add("control", DET, _ev(sf, sf.line_of_offset(m.start())), file=sf.path, control_kind=kind, name=mw, scope="service",
                          routes=[(meth.upper().replace("ALL", "ANY"), path) for meth, path in routes], router_names=ctrls)
    # ---- controllers (syntax tree; the line scanner only for files whose classes do not parse)
    if "@Controller" in text and not _controllers(idx, sf, facts):
        _controllers_by_lines(idx, sf, facts, text, lines)
    if MSG_ANY_RX.search(text):
        _consumers(idx, sf, facts)
    # ---- gRPC / message handlers in Nest microservices
    for m in re.finditer(r"@GrpcMethod\(\s*['\"`](\w+)['\"`]", text):
        facts.add("entry_point", DET, _ev(sf, sf.line_of_offset(m.start())), file=sf.path, protocol="grpc", method="grpc", path=m.group(1), router="<grpc>", handler_scope="file")
    # ---- data access through typed fields
    if not re.search(r"(Repository|EntityManager|DataSource|InjectModel|Prisma|HttpService|getRepository)", text):
        return
    for n in walk(sf.tree.root_node):
        if n.type != "call_expression":
            continue
        fn = n.child_by_field_name("function")
        if fn is None:
            continue
        ftxt = re.sub(r"\s+", "", sf.node_text(fn))
        line = sf.line(n)
        m = re.match(r"^(?:await)?(?:this\.)?(?:\w+\.)?getRepository$", ftxt)
        if m:
            args = n.child_by_field_name("arguments")
            ent = sf.node_text(args.named_children[0]) if args is not None and args.named_child_count else None
            if ent and re.match(r"^[A-Z]\w*$", ent):
                decl = n.parent
                while decl is not None and decl.type in ("await_expression", "as_expression", "parenthesized_expression", "non_null_expression"):
                    decl = decl.parent
                if decl is not None and decl.type == "variable_declarator" and decl.child_by_field_name("name") is not None:
                    local = sf.node_text(decl.child_by_field_name("name"))
                    uses = re.findall(r"\b" + re.escape(local) + r"\.(\w+)\s*\(", text)
                    if any(u in ORM_READ or u in ORM_WRITE for u in uses):
                        continue     # `const repo = getRepository(E)`: the JS detector records each use of repo
                # the operation is the method chained on the repository, when present
                parent = n.parent
                op = sf.node_text(parent.child_by_field_name("property")) if parent is not None and parent.type == "member_expression" and parent.child_by_field_name("property") is not None else "createQueryBuilder"
                facts.add("store_access", DET, _ev(sf, line), file=sf.path, technology=tech, operation="write" if op in ORM_WRITE and op not in ORM_READ else "read", logical_name=_entity_logical(entities, ent), method=op)
            continue
        m = re.match(r"^this\.(\w+)\.(\w+)(?:\.(\w+))?$", ftxt)
        if not m:
            continue
        cls = idx.classes.class_at(sf.path, line)
        ft = idx.classes.field_type(sf.path, cls, m.group(1)) if cls else None
        if not ft:
            continue
        ftype, generic = ft
        op = m.group(3) or m.group(2)
        if ftype in ("Repository", "TreeRepository", "MongoRepository", "EntityRepository") or (generic is None and idx.classes.base_generic(idx.type_file(sf, ftype) or "", ftype, ("Repository", "TreeRepository", "MongoRepository", "EntityRepository"))):
            ent = generic or idx.classes.base_generic(idx.type_file(sf, ftype) or "", ftype, ("Repository", "TreeRepository", "MongoRepository", "EntityRepository"))
            if m.group(3) is None and (op in ORM_READ or op in ORM_WRITE):
                facts.add("store_access", DET, _ev(sf, line), file=sf.path, technology=tech, operation="write" if op in ORM_WRITE and op not in ORM_READ else "read", logical_name=_entity_logical(entities, ent), method=op)
        elif ftype in ("EntityManager", "DataSource", "Connection") and (m.group(2) in ORM_READ or m.group(2) in ORM_WRITE):
            args = n.child_by_field_name("arguments")
            ent = sf.node_text(args.named_children[0]) if args is not None and args.named_child_count and args.named_children[0].type == "identifier" else None
            facts.add("store_access", DET, _ev(sf, line), file=sf.path, technology=tech, operation="write" if m.group(2) in ORM_WRITE and m.group(2) not in ORM_READ else "read", logical_name=_entity_logical(entities, ent) if ent and ent[:1].isupper() else None, method=m.group(2))
        elif ftype == "Model" and (op in ORM_READ or op in ORM_WRITE):
            facts.add("store_access", DET, _ev(sf, line), file=sf.path, technology="mongodb", operation="write" if op in ORM_WRITE and op not in ORM_READ else "read", logical_name=_mongoose_collection(idx, *reversed(_mongoose_model(idx, sf, cls, m.group(1), generic))), method=op)
        elif re.search(r"Prisma(Service|Client)$", ftype) and m.group(3) and (m.group(3) in ORM_READ or m.group(3) in ORM_WRITE):
            facts.add("store_access", DET, _ev(sf, line), file=sf.path, technology="sql", operation="write" if m.group(3) in ORM_WRITE and m.group(3) not in ORM_READ else "read", logical_name=m.group(2), method=m.group(3))
        elif ftype == "HttpService" and m.group(2) in ("get", "post", "put", "patch", "delete", "request"):
            args = n.child_by_field_name("arguments")
            url = sf.node_text(args.named_children[0]).strip("'\"`") if args is not None and args.named_child_count else ""
            host, scheme = host_of_url(url)
            facts.add("outbound_call", DET, _ev(sf, line), file=sf.path, protocol=scheme or "unknown", operation=m.group(2), sdk_service=None, host=host or "variable:" + url[:40], entity_kind="system", package="@nestjs/axios")
            if scheme == "http" and host and not is_local(host):
                facts.add("weakness", DET, _ev(sf, line), file=sf.path, weakness_kind="unencrypted_transport", name=f"plain http:// to {host}")


# ---------------------------------------------------------------- configuration values (@nestjs/config)
# Configuration expressions evaluated with what the repository states statically: literals, constants, enum
# members, `registerAs('<ns>', () => ({...}))` factories (called directly or read through ConfigService.get /
# getOrThrow('<ns>.<key>')), and `process.env.X`, whose value is the one the repository's deployment descriptors
# give it (see js._env_values_index); a variable they leave unset takes the `||` / `??` default the code names.
class _NA:
    """Not statically known."""


class _Unset:
    """process.env.X that no deployment descriptor sets: only a `||` / `??` default gives it a value."""


NA, UNSET = _NA(), _Unset()


class NestConfig:
    def __init__(self, idx):
        self.idx = idx
        self._ns = None
        self._dead = {}

    @classmethod
    def of(cls, idx):
        if "_nest_config" not in idx.__dict__:
            idx.__dict__["_nest_config"] = cls(idx)
        return idx.__dict__["_nest_config"]

    # ---- registerAs namespaces
    def _factory_object(self, sf, call):
        """The object literal a registerAs / config factory call returns, else None."""
        from .js import _args, _unwrap
        args = _args(call.child_by_field_name("arguments"))
        fn = _unwrap(args[-1]) if args else None
        return self._returned_object(sf, fn)

    @staticmethod
    def _returned_object(sf, fn):
        from .js import _unwrap
        if fn is None or fn.type not in ("arrow_function", "function_expression", "function"):
            return None
        body = _unwrap(fn.child_by_field_name("body"))
        if body is not None and body.type == "object":
            return body
        if body is not None and body.type == "statement_block":
            rets = [c for c in body.named_children if c.type == "return_statement"]
            if len(rets) == 1 and rets[0].named_children:
                o = _unwrap(rets[0].named_children[0])
                return o if o is not None and o.type == "object" else None
        return None

    def namespaces(self):
        if self._ns is None:
            self._ns = {}
            for sf in _ts_files(self.idx):
                if "registerAs" not in sf.text:
                    continue
                for n in walk(sf.tree.root_node):
                    if n.type == "call_expression" and self._is_register_as(sf, n):
                        from .js import _args
                        a = _args(n.child_by_field_name("arguments"))
                        obj = self._factory_object(sf, n)
                        if a and a[0].type == "string" and obj is not None:
                            self._ns.setdefault(sf.node_text(a[0])[1:-1], []).append((sf, obj))
        return self._ns

    @staticmethod
    def _is_register_as(sf, call):
        fn = call.child_by_field_name("function")
        return fn is not None and re.sub(r"\s+", "", sf.node_text(fn)).split(".")[-1] == "registerAs"

    # ---- values
    def env(self, var, path):
        from .js import _env_values_index
        if var in self._override:
            return self._override[var]
        inscope = lambda scope: not scope or path == scope or path.startswith(scope.rstrip("/") + "/")
        vals = {v for scope, v in _env_values_index(self.idx).get(var, ()) if inscope(scope)}
        vals |= {v for scope, v in self._env_files()[0].get(var, ()) if inscope(scope)}
        if not vals:
            if self._unset_reads is not None:
                self._unset_reads.add(var)
            return UNSET
        return vals.pop() if len(vals) == 1 else NA

    _override = {}
    _unset_reads = None

    def _env_files(self):
        """({NAME: [(scope, value)]} of the env files a deployment descriptor puts in place as the running `.env`
        (a Dockerfile `cp|mv <file> .env` / `COPY <file> .env`, a compose service's `env_file`), {NAME: {values}} of
        the documented env files that only show settings (env-example*, .env.example, *.env.sample, ...))."""
        cached = self.__dict__.get("_envf")
        if cached is not None:
            return cached
        import os
        from .js import _DEV_DESCRIPTOR_RX
        from ..index import IGNORE_DIRS
        root = self.idx.root
        kv = re.compile(r"^\s*(?:export\s+)?([A-Za-z_]\w*)\s*=\s*[\"']?([^\s\"'#]*)", re.M)

        def read_kv(rel):
            try:
                with open(os.path.join(root, rel), encoding="utf-8", errors="replace") as fh:
                    return [(k, v) for k, v in kv.findall(fh.read(200000)) if v and not v.startswith("$")]
            except OSError:
                return []
        placed, documented, descriptors, envs = {}, {}, [], []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(x for x in dirnames if x not in IGNORE_DIRS and not x.startswith("."))
            for fn in sorted(filenames):
                rel = os.path.relpath(os.path.join(dirpath, fn), root).replace(os.sep, "/")
                if fn.startswith("Dockerfile") or fn.endswith(".Dockerfile") or (fn.startswith(("docker-compose", "compose.")) and fn.endswith((".yml", ".yaml"))):
                    descriptors.append(rel)
                elif re.search(r"(?:^|[._-])env(?:[._-]|$)", fn, re.I) and not fn.endswith((".ts", ".js", ".mjs", ".cjs", ".json", ".py", ".md", ".d.ts", ".sh", ".yml", ".yaml")):
                    envs.append(rel)

        def place(src_rel, scope):
            for k, v in read_kv(src_rel):
                placed.setdefault(k, []).append((scope, v))
            return src_rel
        used = set()
        for rel in descriptors:
            fn, d = os.path.basename(rel), os.path.dirname(rel)
            stem = fn[len("Dockerfile"):] if fn.startswith("Dockerfile") else re.sub(r"^(docker-)?compose", "", fn) if "compose" in fn else fn
            if _DEV_DESCRIPTOR_RX.search(stem):
                continue
            try:
                with open(os.path.join(root, rel), encoding="utf-8", errors="replace") as fh:
                    text = fh.read(400000)
            except OSError:
                continue
            if "compose" in fn and fn.endswith((".yml", ".yaml")):
                try:
                    import yaml
                    services = (yaml.safe_load(text) or {}).get("services") or {}
                except Exception:
                    services = {}
                for svc in services.values() if isinstance(services, dict) else ():
                    if not isinstance(svc, dict) or svc.get("build") is None:
                        continue
                    b = svc["build"]
                    ctx = b if isinstance(b, str) else (b.get("context") or ".") if isinstance(b, dict) else "."
                    scope = os.path.normpath(os.path.join(d, str(ctx))).replace(os.sep, "/")
                    scope = "" if scope in (".", "") else scope
                    ef = svc.get("env_file")
                    for e in ef if isinstance(ef, list) else [ef] if ef else []:
                        p = e.get("path") if isinstance(e, dict) else e
                        if isinstance(p, str):
                            used.add(place(os.path.normpath(os.path.join(d, p)).replace(os.sep, "/"), scope))
                continue
            # a Dockerfile: the env file it copies into place as `.env` (relative to the build context, taken as
            # the Dockerfile's directory)
            for m in re.finditer(r"\b(?:cp|mv)\s+(?:-\w+\s+)*([^\s;&|]+)\s+([^\s;&|]*)", text):
                if os.path.basename(m.group(2)) in (".env", ".env.production") and os.path.basename(m.group(1)) not in (".env", ".env.production"):
                    used.add(place(os.path.normpath(os.path.join(d, m.group(1))).replace(os.sep, "/"), d))
            for m in re.finditer(r"^\s*COPY\s+(?:--\S+\s+)*(\S+)\s+(\S+)\s*$", text, re.M | re.I):
                if os.path.basename(m.group(2)) in (".env", ".env.production") and os.path.basename(m.group(1)) not in (".env", ".env.production"):
                    used.add(place(os.path.normpath(os.path.join(d, m.group(1))).replace(os.sep, "/"), d))
        for rel in envs:
            if rel in used:
                continue
            fn = os.path.basename(rel)
            if fn.startswith(".env") and not _DEV_DESCRIPTOR_RX.search(fn[len(".env"):]):
                continue                     # a deployment .env: js._env_values_index reads it
            for k, v in read_kv(rel):
                documented.setdefault(k, set()).add(v)
        self.__dict__["_envf"] = (placed, documented)
        return self.__dict__["_envf"]

    def decide(self, sf, node):
        """Truth of a configuration condition, or None when it is not decided. A variable no deployment descriptor
        sets takes the code's default only when the values the repository's documented env files give it
        (env-example*, .env.example, ...) lead to the same outcome: a `?? ''` fallback does not decide a setting
        the repository leaves to deployment."""
        self._unset_reads = set()
        try:
            b = self.truth(self.ev(sf, node))
            reads = self._unset_reads
        finally:
            self._unset_reads = None
        if b is None:
            return None
        documented = self._env_files()[1]
        for var in sorted(reads):
            for alt in sorted(documented.get(var, ())):
                self._override = {var: alt}
                try:
                    b2 = self.truth(self.ev(sf, node))
                finally:
                    self._override = {}
                if b2 != b:
                    return None
        return b

    def _const_value(self, sf, node, name):
        """Value node of a `const` binding visible at `node` (here or imported), else (None, None)."""
        from .js import _scope_decl, _imported_value
        found, v = _scope_decl(sf, name, node)
        if found:
            d = v.parent if v is not None else None
            if d is None or d.type != "variable_declarator" or d.parent is None or not sf.node_text(d.parent).startswith("const"):
                return None, None
            return sf, v
        f, v = _imported_value(self.idx, sf, name)
        if v is None or f not in self.idx.files:
            return None, None
        tsf = self.idx.files[f]
        d = v.parent
        if d is not None and d.type == "variable_declarator" and not (d.parent is not None and tsf.node_text(d.parent).startswith("const")):
            return None, None
        return tsf, v

    def ev(self, sf, node, depth=0):
        """The value of an expression: str / number / bool / None / list / ('obj', sf, node), UNSET, or NA."""
        from .js import _unwrap, _args, _static_strings, _object_pairs
        node = _unwrap(node)
        if node is None or depth > 12:
            return NA
        t = node.type
        txt = sf.node_text(node)
        if t == "string":
            return txt[1:-1]
        if t == "number":
            try:
                return float(txt) if "." in txt else int(txt, 0)
            except ValueError:
                return NA
        if t in ("true", "false"):
            return t == "true"
        if t in ("null", "undefined") or (t == "identifier" and txt == "undefined"):
            return None
        if t == "template_string":
            out = ""
            for c in node.children:
                if c.type == "template_substitution":
                    v = self.ev(sf, c.named_children[0] if c.named_children else None, depth + 1)
                    if isinstance(v, (_NA, _Unset)) or isinstance(v, (list, tuple)):
                        return NA
                    out += "" if v is None else str(v)
                elif c.type != "`":
                    out += sf.node_text(c)
            return out
        if t == "array":
            out = []
            for c in _args(node):
                v = self.ev(sf, c, depth + 1)
                if isinstance(v, (_NA, _Unset)):
                    return NA
                out.append(v)
            return out
        if t == "object":
            return ("obj", sf, node)
        if t == "unary_expression" and txt.startswith("!"):
            v = self.ev(sf, node.child_by_field_name("argument"), depth + 1)
            b = self.truth(v)
            return NA if b is None else (not b)
        if t == "binary_expression":
            op = sf.node_text(node.child_by_field_name("operator")).strip()
            left = self.ev(sf, node.child_by_field_name("left"), depth + 1)
            if op in ("||", "??", "&&"):
                if isinstance(left, _NA):
                    return NA
                if op == "??":
                    return self.ev(sf, node.child_by_field_name("right"), depth + 1) if left is None or isinstance(left, _Unset) else left
                if isinstance(left, _Unset):
                    return self.ev(sf, node.child_by_field_name("right"), depth + 1) if op == "||" else NA
                b = self.truth(left)
                if op == "||":
                    return left if b else self.ev(sf, node.child_by_field_name("right"), depth + 1)
                return self.ev(sf, node.child_by_field_name("right"), depth + 1) if b else left
            if op in ("===", "==", "!==", "!="):
                right = self.ev(sf, node.child_by_field_name("right"), depth + 1)
                if any(isinstance(x, (_NA, _Unset, tuple)) for x in (left, right)):
                    return NA
                eq = left == right
                return eq if op in ("===", "==") else not eq
            return NA
        if t == "ternary_expression":
            b = self.truth(self.ev(sf, node.child_by_field_name("condition"), depth + 1))
            if b is None:
                return NA
            return self.ev(sf, node.child_by_field_name("consequence" if b else "alternative"), depth + 1)
        if t == "identifier":
            tsf, v = self._const_value(sf, node, txt)
            if v is None:
                return NA
            return self.ev(tsf, v, depth + 1)
        if t == "member_expression":
            obj, prop = _unwrap(node.child_by_field_name("object")), node.child_by_field_name("property")
            flat = re.sub(r"\s+", "", txt)
            m = re.fullmatch(r"process\.env\.(\w+)", flat)
            if m:
                return self.env(m.group(1), sf.path)
            if obj is not None and prop is not None and obj.type == "identifier":
                ev_ = self._enum_member(sf, sf.node_text(obj), sf.node_text(prop))
                if ev_ is not None:
                    return ev_
            if obj is not None and prop is not None and obj.type in ("call_expression", "identifier", "member_expression"):
                base = self.ev(sf, obj, depth + 1)
                if isinstance(base, tuple) and base[0] == "obj":
                    pairs = _object_pairs(base[1], base[2])
                    key = sf.node_text(prop)
                    if key in pairs:
                        return self.ev(base[1], pairs[key], depth + 1)
                    return NA
            s = _static_strings(self.idx, sf, node)
            return s[0] if s and len(s) == 1 else NA
        if t == "call_expression":
            fn = _unwrap(node.child_by_field_name("function"))
            args = _args(node.child_by_field_name("arguments"))
            if fn is None:
                return NA
            if fn.type == "member_expression":
                prop = sf.node_text(fn.child_by_field_name("property") or fn)
                recv = fn.child_by_field_name("object")
                if prop == "includes" and len(args) == 1:
                    arr, x = self.ev(sf, recv, depth + 1), self.ev(sf, args[0], depth + 1)
                    if isinstance(arr, (list, str)) and not isinstance(x, (_NA, _Unset, tuple, list)) and (isinstance(arr, list) or isinstance(x, str)):
                        return x in arr
                    return NA
                if prop in ("get", "getOrThrow") and args and args[0].type == "string" and self._is_config_service(sf, recv):
                    return self.lookup(sf.node_text(args[0])[1:-1], depth + 1)
                return NA
            if fn.type == "identifier":
                if self._is_register_as(sf, node):
                    obj = self._factory_object(sf, node)
                    return ("obj", sf, obj) if obj is not None else NA
                tsf, v = self._callee(sf, fn)
                v = _unwrap(v)
                if v is None:
                    return NA
                if v.type == "call_expression" and self._is_register_as(tsf, v):
                    obj = self._factory_object(tsf, v)
                    return ("obj", tsf, obj) if obj is not None else NA
                obj = self._returned_object(tsf, v) if not args else None
                return ("obj", tsf, obj) if obj is not None else NA
            return NA
        return NA

    def _enum_member(self, sf, enum, member):
        """String value of a TypeScript enum member `Enum.MEMBER` (`MEMBER = 'value'`), the enum declared in this
        file or the one it is imported from; else None."""
        tgt = sf
        if enum in self.idx.files[sf.path].bindings:
            p = self.idx.resolve(sf, sf.bindings[enum])
            tgt = self.idx.files.get(p) if p else None
        if tgt is None:
            return None
        m = re.search(r"\benum\s+" + re.escape(enum) + r"\s*\{([^}]*)\}", tgt.text)
        if not m:
            return None
        mm = re.search(r"(?:^|[,{\s])" + re.escape(member) + r"\s*=\s*(['\"`])([^'\"`]*)\1", m.group(1))
        return mm.group(2) if mm else None

    def _callee(self, sf, fn):
        from .js import _scope_decl, _imported_value
        name = sf.node_text(fn)
        found, v = _scope_decl(sf, name, fn)
        if found:
            return sf, v
        f, v = _imported_value(self.idx, sf, name)
        return (self.idx.files[f], v) if v is not None and f in self.idx.files else (None, None)

    def _is_config_service(self, sf, recv):
        """A receiver that is @nestjs/config's ConfigService: `app.get(ConfigService)`, a parameter or field typed
        ConfigService (`configService: ConfigService<AllConfigType>`)."""
        from .js import _scope_decl, _unwrap
        if recv is None or "ConfigService" not in sf.text:
            return False
        r = re.sub(r"\s+", "", sf.node_text(recv))
        if r.startswith("this."):
            cls = self.idx.classes.class_at(sf.path, sf.line(recv))
            ft = self.idx.classes.field_type(sf.path, cls, r[5:]) if cls else None
            return bool(ft and ft[0] == "ConfigService")
        if not re.fullmatch(r"\w+", r):
            return False
        found, v = _scope_decl(sf, r, recv)
        if found and v is not None:
            return bool(re.search(r"\bget\s*(?:<[^()]*>)?\s*\(\s*ConfigService\b", sf.node_text(v)))
        # a parameter: its declared type
        return bool(re.search(r"\b" + re.escape(r) + r"\s*:\s*ConfigService\b", sf.text))

    def lookup(self, dotted, depth=0):
        """ConfigService.get('<ns>.<key>[.<key>]'): the value the namespace's factory gives the key."""
        from .js import _object_pairs
        parts = dotted.split(".")
        if len(parts) < 2:
            return NA
        cands = self.namespaces().get(parts[0]) or []
        if len(cands) != 1:
            return NA
        sf, obj = cands[0]
        cur = ("obj", sf, obj)
        for k in parts[1:]:
            if not (isinstance(cur, tuple) and cur[0] == "obj"):
                return NA
            pairs = _object_pairs(cur[1], cur[2])
            if k not in pairs:
                return NA
            cur = self.ev(cur[1], pairs[k], depth + 1)
        return cur

    @staticmethod
    def truth(v):
        """JavaScript truthiness of a known value, else None."""
        if isinstance(v, (_NA, _Unset)):
            return None
        if isinstance(v, tuple):
            return True
        if isinstance(v, list):
            return True
        return bool(v)

    def string(self, sf, node):
        v = self.ev(sf, node)
        return v if isinstance(v, str) else None


def _global_prefix(idx, sf, facts):
    """app.setGlobalPrefix(prefix, { exclude }): the prefix is a literal, a constant, or a configuration value
    (ConfigService lookup of a registerAs namespace, process.env with a default); `exclude` lists routes (paths,
    or { path, method }) the prefix does not apply to. A prefix that cannot be resolved is a gap, not ''."""
    from .js import _args, _static_strings, _obj_entries, _unwrap
    for n in walk(sf.tree.root_node):
        if n.type != "call_expression":
            continue
        fn = n.child_by_field_name("function")
        if fn is None or fn.type != "member_expression" or sf.node_text(fn.child_by_field_name("property") or fn) != "setGlobalPrefix":
            continue
        args = _args(n.child_by_field_name("arguments"))
        if not args:
            continue
        vals = _static_strings(idx, sf, args[0])
        prefix = vals[0] if vals and len(vals) == 1 else NestConfig.of(idx).string(sf, args[0])
        line = sf.line(n)
        if prefix is None:
            facts.add("unresolved", DET, _ev(sf, line), file=sf.path,
                      detail=f"the global prefix at {sf.path}:{line} ({sf.node_text(args[0])[:60]}) is not statically resolvable; routes are shown without it")
            continue
        exclude = []
        opts = _unwrap(args[1]) if len(args) > 1 else None
        if opts is not None and opts.type == "object":
            ex = _unwrap(_obj_entries(sf, opts).get("exclude"))
            for e in (_args(ex) if ex is not None and ex.type == "array" else []):
                e = _unwrap(e)
                if e is not None and e.type == "object":
                    ent = _obj_entries(sf, e)
                    p = _static_strings(idx, sf, ent["path"]) if "path" in ent else None
                    mm = re.search(r"RequestMethod\.(\w+)", sf.node_text(ent["method"])) if "method" in ent else None
                    meth = mm.group(1).upper().replace("ALL", "ANY") if mm else "ANY"
                else:
                    p, meth = _static_strings(idx, sf, e), "ANY"
                if p is None:
                    facts.add("unresolved", DET, _ev(sf, line), file=sf.path, detail=f"an `exclude` entry of the global prefix at {sf.path}:{line} is not static; the prefix is applied to every route")
                    continue
                exclude += [(meth, x) for x in p]
        facts.add("global_prefix", DET, _ev(sf, line), file=sf.path, prefix=prefix, **({"exclude": exclude} if exclude else {}))


# ---------------------------------------------------------------- uploads stored on the local disk
UPLOAD_INTERCEPTORS = ("FileInterceptor", "FilesInterceptor", "FileFieldsInterceptor", "AnyFilesInterceptor")


def _disk_dirs(idx, sf, node):
    """Directories that multer disk storage inside `node` writes to: diskStorage({ destination: '<dir>' }) and
    the `dest: '<dir>'` option (multer, MulterModule.register, FileInterceptor options). -> [(dir, line)];
    a computed destination is None."""
    from .js import _args, _obj_entries, _unwrap, _static_strings
    out = []
    for n in walk(node):
        if n.type == "call_expression":
            fn = n.child_by_field_name("function")
            if fn is None or sf.node_text(fn).split(".")[-1] != "diskStorage":
                continue
            a = _args(n.child_by_field_name("arguments"))
            o = _unwrap(a[0]) if a else None
            d = _obj_entries(sf, o).get("destination") if o is not None and o.type == "object" else None
            v = _static_strings(idx, sf, d) if d is not None else None
            out.append(((v[0] if v and len(v) == 1 else None) if d is not None else None, sf.line(n)))
        elif n.type == "pair" and sf.node_text(n.child_by_field_name("key")).strip("'\"") == "dest" and _multer_options(sf, n):
            v = _static_strings(idx, sf, n.child_by_field_name("value"))
            out.append((v[0] if v and len(v) == 1 else None, sf.line(n)))
    return out


def _multer_options(sf, pair):
    """True when an object property sits in the options of multer(), MulterModule.register / registerAsync or an
    upload interceptor."""
    p = pair.parent
    for _ in range(8):
        if p is None:
            return False
        if p.type == "call_expression":
            fn = p.child_by_field_name("function")
            last = re.sub(r"\s+", "", sf.node_text(fn)).split(".")[-1] if fn is not None else ""
            if last == "multer" or last in UPLOAD_INTERCEPTORS or (last in ("register", "registerAsync") and "MulterModule" in sf.node_text(fn)):
                return True
        p = p.parent
    return False


def _dir_key(d):
    d = re.sub(r"^\./", "", (d or "").strip()).rstrip("/")
    return d or None


def _upload_stores(idx, facts):
    """A user-upload directory is a filesystem store: multer disk storage configured for a Nest module
    (MulterModule.register / registerAsync in its @Module) or inline in an interceptor's options is written by the
    handlers of that module's controllers that take files (FileInterceptor and its siblings, @UploadedFile(s));
    res.sendFile / res.download(x, { root: '<dir>' }) of the same directory reads it."""
    from .js import _obj_entries, _unwrap, _args, _static_strings
    files = [sf for sf in _ts_files(idx) if "multer" in sf.text.lower() or "Multer" in sf.text]
    if not files:
        return
    ctrl_dirs = {}            # (file, controller class) -> [dir]
    known = set()
    for sf in files:
        for cnode, decos in _class_nodes(sf):
            mod = next((d for d in decos if re.match(r"^@Module\s*\(", sf.node_text(d))), None)
            if mod is None or "Multer" not in sf.node_text(mod):
                continue
            dirs = _disk_dirs(idx, sf, mod)
            for d, line in dirs:
                if d is None:
                    facts.add("unresolved", DET, _ev(sf, line), file=sf.path, detail=f"multer disk storage at {sf.path}:{line} has a computed destination; the upload directory is not shown as a store")
            dirs = [_dir_key(d) for d, _l in dirs if _dir_key(d)]
            if not dirs:
                continue
            a = _deco_args(mod)
            obj = _unwrap(a[0]) if a else None
            ctl = _obj_entries(sf, obj).get("controllers") if obj is not None and obj.type == "object" else None
            for c in (_args(_unwrap(ctl)) if ctl is not None and _unwrap(ctl).type == "array" else []):
                name = sf.node_text(c)
                tgt = idx.resolve(sf, sf.bindings[name]) if name in sf.bindings else sf.path
                if tgt:
                    ctrl_dirs.setdefault((tgt, name), []).extend(dirs)
                    known.update(dirs)
    for sf in _ts_files(idx):
        if "@Controller" not in sf.text:
            continue
        for cnode, decos in _class_nodes(sf):
            nm = cnode.child_by_field_name("name")
            if nm is None or not any(re.match(r"^@Controller\s*\(", sf.node_text(d)) for d in decos):
                continue
            cls = sf.node_text(nm)
            for mdecos, meth in _methods(cnode):
                block = "\n".join(sf.node_text(d) for d in mdecos)
                takes = re.search(r"@UseInterceptors\([^@]*\b(" + "|".join(UPLOAD_INTERCEPTORS) + r")\s*\(", block) or \
                    re.search(r"@UploadedFiles?\s*\(", sf.node_text(meth.child_by_field_name("parameters") or meth))
                if not takes:
                    continue
                inline = _disk_dirs_block(idx, sf, mdecos)     # FileInterceptor('file', { storage: diskStorage({ destination }) })
                own = None if inline else _own_storage(idx, sf, mdecos)
                if own == "unknown":
                    facts.add("unresolved", DET, _ev(sf, sf.line(meth)), file=sf.path,
                              detail=f"the upload storage of {cls}.{sf.node_text(meth.child_by_field_name('name') or meth)} at {sf.path}:{sf.line(meth)} is not statically known; no upload directory is shown for it")
                # the interceptor's own `storage` replaces the module's multer options (and takes precedence over `dest`)
                dirs = sorted(set(inline or ([] if own else ctrl_dirs.get((sf.path, cls), []))))
                mname = meth.child_by_field_name("name")
                for d in dirs:
                    known.add(d)
                    facts.add("store_access", DET, _ev(sf, sf.line(mname if mname is not None else meth)), file=sf.path, technology="filesystem", operation="write",
                              logical_name=d.split("/")[-1], method=takes.group(1) if takes.re.pattern.startswith("@UseInterceptors") else "UploadedFile")
    if not known:
        return
    for sf in _ts_files(idx):
        if "sendFile" not in sf.text and "download" not in sf.text:
            continue
        for n in walk(sf.tree.root_node):
            if n.type != "call_expression":
                continue
            fn = n.child_by_field_name("function")
            if fn is None or fn.type != "member_expression" or sf.node_text(fn.child_by_field_name("property") or fn) not in ("sendFile", "download"):
                continue
            a = _args(n.child_by_field_name("arguments"))
            opts = next((_unwrap(x) for x in a[1:] if _unwrap(x) is not None and _unwrap(x).type == "object"), None)
            root = _obj_entries(sf, opts).get("root") if opts is not None else None
            v = _static_strings(idx, sf, root) if root is not None else None
            d = _dir_key(v[0]) if v and len(v) == 1 else None
            if d in known:
                facts.add("store_access", DET, _ev(sf, sf.line(n)), file=sf.path, technology="filesystem", operation="read",
                          logical_name=d.split("/")[-1], method=sf.node_text(fn.child_by_field_name("property")))


def _own_storage(idx, sf, decos):
    """The storage an upload interceptor sets in its own options (which replace the module's multer options):
    'memory' for memoryStorage(), 'unknown' for another value that is not disk storage, None when it sets none."""
    from .js import _obj_entries, _unwrap, _args
    for deco in decos:
        for n in walk(deco):
            if n.type != "call_expression":
                continue
            fn = n.child_by_field_name("function")
            if fn is None or re.sub(r"\s+", "", sf.node_text(fn)).split(".")[-1] not in UPLOAD_INTERCEPTORS:
                continue
            for a in _args(n.child_by_field_name("arguments")):
                a = _unwrap(a)
                if a is None or a.type != "object":
                    continue
                st = _unwrap(_obj_entries(sf, a).get("storage"))
                if st is None:
                    continue
                if st.type == "call_expression" and sf.node_text(st.child_by_field_name("function") or st).split(".")[-1] == "memoryStorage":
                    return "memory"
                return "unknown"
    return None


def _disk_dirs_block(idx, sf, decos):
    return [_dir_key(d) for deco in decos for d, _l in _disk_dirs(idx, sf, deco) if _dir_key(d)]


# ---------------------------------------------------------------- configuration-selected modules and branches
_COND_HINT_RX = re.compile(r"process\.env|[cC]onfig")


def _dead_ranges(idx, sf):
    """[(start byte, end byte, condition text)] of the branches of ternaries and if statements whose condition the
    checked-in configuration decides (see NestConfig): the branch not taken."""
    cache = idx.__dict__.setdefault("_nest_dead", {})
    if sf.path in cache:
        return cache[sf.path]
    cfg, out, undecided = NestConfig.of(idx), [], []
    proj = {nm for nm, spec in sf.bindings.items() if idx.resolve(sf, spec)}
    for n in walk(sf.tree.root_node):
        if n.type not in ("ternary_expression", "if_statement"):
            continue
        cond = n.child_by_field_name("condition")
        if cond is None:
            continue
        ct = sf.node_text(cond)
        if not (_COND_HINT_RX.search(ct) or any(re.search(r"\b" + re.escape(nm) + r"\b", ct) for nm in proj)):
            continue
        b = cfg.decide(sf, cond)
        if b is None:
            undecided.append((n, re.sub(r"\s+", " ", ct)[:80], sf.line(cond)))
            continue
        dead = n.child_by_field_name("alternative" if b else "consequence")
        if dead is not None:
            out.append((dead.start_byte, dead.end_byte, re.sub(r"\s+", " ", ct)[:80], sf.line(cond)))
    cache[sf.path] = out
    idx.__dict__.setdefault("_nest_undecided", {})[sf.path] = undecided
    return out


def _in_dead(idx, sf, node):
    return any(s <= node.start_byte and node.end_byte <= e for s, e, _c, _l in _dead_ranges(idx, sf))


def _dead_line(idx, sf, line):
    """True when every non-blank character of `line` is inside a branch the configuration does not take."""
    rs = _dead_ranges(idx, sf)
    if not rs or line < 1 or line > len(sf.lines):
        return None
    raw = sf.text.encode("utf-8")
    starts = sf.__dict__.get("_nest_line_starts")
    if starts is None:
        starts, off = [], 0
        for ln in sf.text.split("\n"):
            starts.append(off); off += len(ln.encode("utf-8")) + 1
        sf.__dict__["_nest_line_starts"] = starts
    a = starts[line - 1]
    b = starts[line] - 1 if line < len(starts) else len(raw)
    seg = raw[a:b]
    lo = a + (len(seg) - len(seg.lstrip()))
    hi = a + len(seg.rstrip())
    if hi <= lo:
        return None
    return next(((c, l) for s, e, c, l in rs if s <= lo and hi <= e), None)


def _unselected(idx, facts):
    """Code the checked-in configuration does not run is not part of the described system: a Nest module that is
    imported only in a branch the configuration does not take (`isDocumentDatabase ? DocumentModule :
    RelationalModule` with the defaults the repository states), the files only it brings in, and statements inside
    such branches. Their store accesses and outbound calls are marked `unselected` (kept as facts, left out of the
    model) and a gap names each alternative. A condition the tool cannot decide leaves both branches in."""
    ts = _ts_files(idx)
    if not any("@Module" in sf.text for sf in ts):
        return
    modules = {}                      # module class -> file
    for sf in ts:
        if "@Module" in sf.text:
            for cnode, decos in _class_nodes(sf):
                nm = cnode.child_by_field_name("name")
                if nm is not None and any(re.match(r"^@Module\s*\(", sf.node_text(d)) for d in decos):
                    modules.setdefault(sf.node_text(nm), sf.path)
    dead_refs = {}                    # module class -> (condition, file, line)
    for sf in ts:
        if not any(nm in sf.text for nm in modules):
            continue
        rs = _dead_ranges(idx, sf)
        if not rs:
            continue
        for n in walk(sf.tree.root_node):
            if n.type == "identifier" and sf.node_text(n) in modules and _in_dead(idx, sf, n):
                c = next(((c, l) for s, e, c, l in rs if s <= n.start_byte and n.end_byte <= e))
                dead_refs.setdefault(sf.node_text(n), (c[0], sf.path, c[1]))
    for sf in ts:              # a choice between modules the tool cannot decide: both stay in, and the gap says so
        for n, cond, line in idx.__dict__.get("_nest_undecided", {}).get(sf.path, ()):
            if n.type != "ternary_expression":
                continue
            alts = [sf.node_text(x) for x in walk(n) if x.type == "identifier" and sf.node_text(x) in modules]
            if len(set(alts)) > 1:
                facts.add("unresolved", DET, _ev(sf, line), file=sf.path,
                          detail=f"the choice between {', '.join(sorted(set(alts)))} (`{cond}` at {sf.path}:{line}) depends on configuration the repository does not fix; every alternative is described")
    if not dead_refs:
        _mark_dead_statements(idx, facts, set(), {})
        return
    live_refs = set()
    for sf in ts:
        for nm in [x for x in dead_refs if x in sf.text]:
            for n in walk(sf.tree.root_node):
                if n.type != "identifier" or sf.node_text(n) != nm:
                    continue
                p, skip = n.parent, False
                while p is not None and not skip:
                    skip = p.type in ("import_statement", "export_clause", "export_specifier")
                    p = p.parent
                if skip or (n.parent is not None and n.parent.type in ("class_declaration", "class") and n.parent.child_by_field_name("name") == n):
                    continue
                if not _in_dead(idx, sf, n):
                    live_refs.add(nm)
                    break
    off = {nm: why for nm, why in dead_refs.items() if nm not in live_refs}
    u0 = {modules[nm] for nm in off}
    # the import graph: files only the unselected modules bring in are not part of the running application
    graph = {}
    for sf in ts:
        graph[sf.path] = sorted({t for spec, _l, _n in sf.imports for t in [idx.resolve(sf, spec)] if t and t != sf.path})
    imported = {t for ts_ in graph.values() for t in ts_}
    roots = [p for p in graph if p not in imported and p not in u0]

    def reach(starts, blocked):
        seen, todo = set(), [s for s in starts if s not in blocked]
        while todo:
            p = todo.pop()
            if p in seen:
                continue
            seen.add(p)
            todo += [t for t in graph.get(p, ()) if t not in blocked and t not in seen]
        return seen
    live = reach(roots, u0)
    unsel = {p: None for p in reach(sorted(u0), set()) - live}
    for nm, (cond, path, line) in sorted(off.items()):
        for p in reach([modules[nm]], set()) - live:
            unsel[p] = unsel[p] or f"module {nm} is imported only when `{cond}` ({path}:{line}) holds, which the checked-in configuration does not select"
        facts.add("unresolved", DET, _ev(idx.files[path], line), file=path,
                  detail=f"{nm} is the alternative of a configuration choice (`{cond}` at {path}:{line}) that the checked-in defaults do not select; its data stores and calls are not described")
    _mark_dead_statements(idx, facts, set(unsel), unsel)


def _mark_dead_statements(idx, facts, unsel_files, reasons):
    noted = set()

    def note(sf, cond, line, what):
        if (sf.path, line) not in noted:
            noted.add((sf.path, line))
            facts.add("unresolved", DET, _ev(sf, line), file=sf.path,
                      detail=f"{what} at {sf.path} runs only in a branch of `{cond}` (line {line}) that the checked-in configuration does not take; not described")
    for kind in ("store_access", "outbound_call"):
        for f in facts.by_kind(kind):
            sf = idx.files.get(f["file"])
            if sf is None or sf.lang not in ("typescript", "tsx") or f.get("unselected"):
                continue
            if f["file"] in unsel_files:
                f["unselected"] = reasons.get(f["file"]) or "in a module the checked-in configuration does not select"
                continue
            if not _dead_ranges(idx, sf):
                continue
            line = f["evidence"][0]["start_line"]
            hit = _dead_line(idx, sf, line)
            if hit:
                f["unselected"] = f"in a branch the checked-in configuration does not take (`{hit[0]}`, line {hit[1]})"
                note(sf, hit[0], hit[1], "a data access or call")
                continue
            if f.get("operation") in ("client_init", "sdk_import"):
                imp = next((names for spec, l, names in sf.imports if l == line and spec == f.get("package")), None)
                if imp:
                    uses = [n for n in walk(sf.tree.root_node) if n.type in ("identifier", "type_identifier") and sf.node_text(n) in imp and not _in_import(n)]
                    if uses and all(_in_dead(idx, sf, n) for n in uses):
                        r = next(((c, l) for s, e, c, l in _dead_ranges(idx, sf) if s <= uses[0].start_byte and uses[0].end_byte <= e))
                        f["unselected"] = f"{f.get('package')} is used only in a branch the checked-in configuration does not take (`{r[0]}`, line {r[1]})"
                        note(sf, r[0], r[1], f"the {f.get('package')} client")


def _in_import(n):
    p = n.parent
    while p is not None:
        if p.type == "import_statement":
            return True
        p = p.parent
    return False
