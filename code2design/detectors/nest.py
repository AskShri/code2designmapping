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
                                      router=cls, route_controls=controls, handler_file=sf.path, handler_symbol=handler, **extra)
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


def _file(idx, sf, facts, tech, entities):
    text, lines = sf.text, sf.lines
    # ---- application bootstrap
    if "NestFactory.create" in text:
        m = re.search(r"NestFactory\.create", text)
        facts.add("app", DET, _ev(sf, sf.line_of_offset(m.start())), file=sf.path, framework="nestjs")
        for m in re.finditer(r"\.setGlobalPrefix\(\s*['\"`]([^'\"`]*)['\"`]", text):
            facts.add("global_prefix", DET, _ev(sf, sf.line_of_offset(m.start())), file=sf.path, prefix=m.group(1))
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
            facts.add("store_access", DET, _ev(sf, line), file=sf.path, technology="mongodb", operation="write" if op in ORM_WRITE and op not in ORM_READ else "read", logical_name=_entity_logical(entities, generic), method=op)
        elif re.search(r"Prisma(Service|Client)$", ftype) and m.group(3) and (m.group(3) in ORM_READ or m.group(3) in ORM_WRITE):
            facts.add("store_access", DET, _ev(sf, line), file=sf.path, technology="sql", operation="write" if m.group(3) in ORM_WRITE and m.group(3) not in ORM_READ else "read", logical_name=m.group(2), method=m.group(3))
        elif ftype == "HttpService" and m.group(2) in ("get", "post", "put", "patch", "delete", "request"):
            args = n.child_by_field_name("arguments")
            url = sf.node_text(args.named_children[0]).strip("'\"`") if args is not None and args.named_child_count else ""
            host, scheme = host_of_url(url)
            facts.add("outbound_call", DET, _ev(sf, line), file=sf.path, protocol=scheme or "unknown", operation=m.group(2), sdk_service=None, host=host or "variable:" + url[:40], entity_kind="system", package="@nestjs/axios")
            if scheme == "http" and host and not is_local(host):
                facts.add("weakness", DET, _ev(sf, line), file=sf.path, weakness_kind="unencrypted_transport", name=f"plain http:// to {host}")
