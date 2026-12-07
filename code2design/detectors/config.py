"""Configuration detectors: docker compose, Kubernetes manifests, Dockerfiles, Terraform, package
manifests, Prisma schemas, committed .env files and appsettings.json. They yield trust boundaries,
declared data stores (with encryption-at-rest and exposure where the descriptor states them),
service hostnames and declared service-to-service links, public exposure, dependency inventories
and credential weaknesses.
Coverage statement: literal values only; Helm templates and Terraform modules are not expanded."""
import json, os, re
import yaml
from ..model import PASSWORD_KEY_RX, PLACEHOLDER_RX, text_evidence
from .common import prisma_tables

DET = "config@0.5"
IMAGE_TECH = [("postgres", "postgres"), ("pgvector", "postgres"), ("timescale", "postgres"), ("postgis", "postgres"), ("mysql", "mysql"), ("mariadb", "mysql"), ("percona", "mysql"), ("mongo", "mongodb"),
              ("redis", "redis"), ("valkey", "redis"), ("keydb", "redis"), ("memcached", "memcached"), ("elasticsearch", "elasticsearch"), ("opensearch", "elasticsearch"), ("kafka", "kafka"), ("redpanda", "kafka"),
              ("rabbitmq", "rabbitmq"), ("minio", "s3"), ("localstack", "s3"), ("mssql", "mssql"), ("sqlserver", "mssql"), ("azure-sql-edge", "mssql"), ("dynamodb", "dynamodb")]
TOOL_IMAGE_RX = re.compile(r"(express|commander|admin|adminer|-ui$|ui-|exporter|insight|kibana|dashboard|studio|browser|manager|proxy$|backup)", re.I)
INFRA_IMAGES = ("nginx", "traefik", "haproxy", "caddy", "envoy", "grafana", "prometheus", "kibana", "logstash", "jaeger", "zipkin", "otel", "pgadmin", "adminer", "mailhog", "maildev", "mailcatcher",
                "zookeeper", "consul", "vault", "portainer", "watchtower", "busybox", "alpine", "certbot", "fluentd", "loki", "tempo", "mongo-express", "redis-commander", "phpmyadmin")
TF_STORES = {"aws_db_instance": None, "aws_rds_cluster": None, "aws_s3_bucket": "s3", "aws_dynamodb_table": "dynamodb", "aws_elasticache_cluster": "redis", "aws_elasticache_replication_group": "redis",
             "aws_sqs_queue": "sqs", "aws_msk_cluster": "kafka", "aws_opensearch_domain": "elasticsearch", "aws_elasticsearch_domain": "elasticsearch", "google_sql_database_instance": None,
             "google_storage_bucket": "gcs", "google_redis_instance": "redis", "azurerm_postgresql_server": "postgres", "azurerm_postgresql_flexible_server": "postgres", "azurerm_mysql_server": "mysql",
             "azurerm_mssql_server": "mssql", "azurerm_redis_cache": "redis", "azurerm_storage_account": "unknown", "azurerm_cosmosdb_account": "unknown"}

# Platform-managed encryption at rest that cannot be switched off (Azure Storage Service Encryption).
ALWAYS_ENCRYPTED_AT_REST = ("azurerm_storage_account",)
# Transport flags that allow cleartext connections to a managed store (CWE-319), azurerm v3 and v4 names.
CLEARTEXT_TRANSPORT = {
    "azurerm_storage_account": [(r"\b(?:enable_https_traffic_only|https_traffic_only_enabled)\s*=\s*false\b", "allows plain HTTP (HTTPS-only disabled)")],
    "azurerm_redis_cache": [(r"\b(?:enable_non_ssl_port|non_ssl_port_enabled)\s*=\s*true\b", "opens the non-TLS port")],
    "azurerm_postgresql_server": [(r"\bssl_enforcement_enabled\s*=\s*false\b", "does not enforce TLS (ssl_enforcement_enabled = false)")],
    "azurerm_mysql_server": [(r"\bssl_enforcement_enabled\s*=\s*false\b", "does not enforce TLS (ssl_enforcement_enabled = false)")],
}


def _ev(path, lines, start, end=None):
    return text_evidence(path, lines, start, end, DET)


def _line(lines, regex, start=0, default=1):
    rx = re.compile(regex)
    for i in range(start, len(lines)):
        if rx.search(lines[i]):
            return i + 1
    return default


def image_tech(image):
    """Data-store technology of a container image, or None (admin tools for a store are not the store)."""
    base = (image or "").split("@")[0].split(":")[0].split("/")[-1].lower()
    if not base or TOOL_IMAGE_RX.search(base):
        return None
    return next((t for k, t in IMAGE_TECH if base == k or base.startswith(k + "-") or base.startswith(k) and base[len(k):].isdigit() or base.endswith("-" + k) or base in (k + "db", k + "ql", "cp-" + k)), None)


def _is_literal_secret(value):
    v = str(value).strip("'\" ")
    return len(v) >= 3 and not v.startswith("$") and not PLACEHOLDER_RX.search(v)


def run(idx, facts):
    projects = {}
    for rel in idx.config_files:
        fn = os.path.basename(rel)
        try:
            text = open(os.path.join(idx.root, rel), encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        lines = text.splitlines() or [""]
        if fn.startswith(("docker-compose", "compose")) and fn.endswith((".yml", ".yaml")):
            projects.setdefault(os.path.dirname(rel), []).append((rel, text, lines))
        elif fn.startswith("Dockerfile"):
            ctx = os.path.dirname(rel) or "."
            ports = [p for l in lines if l.strip().upper().startswith("EXPOSE") for p in l.split()[1:]]
            facts.add("boundary_hint", DET, _ev(rel, lines, _line(lines, r"^\s*(EXPOSE|FROM)\b")), name=os.path.basename(ctx) if ctx != "." else "app", boundary_kind="container", source="dockerfile", context=ctx, ports=ports)
            for i, l in enumerate(lines, 1):
                m = re.match(r"\s*(?:ENV|ARG)\s+([A-Z0-9_]+)[= ]\s*(\S+)", l)
                if m and PASSWORD_KEY_RX.search(m.group(1)) and _is_literal_secret(m.group(2)):
                    facts.add("weakness", DET, _ev(rel, lines, i), file=rel, weakness_kind="plaintext_credentials", name=f"{m.group(1)} set in {fn}")
        elif fn == "package.json":
            try:
                pkg = json.loads(text)
            except ValueError:
                continue
            if not isinstance(pkg, dict):
                continue
            d = os.path.dirname(rel) or "."
            if pkg.get("name"):
                facts.add("module", DET, _ev(rel, lines, _line(lines, r"\"name\"\s*:")), path=d, name=str(pkg["name"]).split("/")[-1])
            deps = sorted((pkg.get("dependencies") or {}).items()) if isinstance(pkg.get("dependencies"), dict) else []
            if deps:
                facts.add("dependencies", DET, _ev(rel, lines, _line(lines, r"\"dependencies\"\s*:")), file=rel, ecosystem="npm", packages=[f"{k}@{v}" for k, v in deps])
        elif fn == "pyproject.toml":
            m = re.search(r"^\[(?:project|tool\.poetry)\][^\[]*?^name\s*=\s*[\"']([^\"']+)", text, re.M | re.S)
            if m:
                facts.add("module", DET, _ev(rel, lines, _line(lines, r"^name\s*=")), path=os.path.dirname(rel) or ".", name=m.group(1))
            dm = re.search(r"^dependencies\s*=\s*\[(.*?)\]", text, re.M | re.S)
            pk = re.findall(r"[\"']([^\"']+)[\"']", dm.group(1)) if dm else []
            if pk:
                facts.add("dependencies", DET, _ev(rel, lines, _line(lines, r"^dependencies\s*=")), file=rel, ecosystem="pypi", packages=sorted(pk))
        elif fn.startswith("requirements") and fn.endswith(".txt"):
            pk = sorted(l.strip() for l in lines if l.strip() and not l.strip().startswith(("#", "-")))
            if pk:
                facts.add("dependencies", DET, _ev(rel, lines, 1), file=rel, ecosystem="pypi", packages=pk)
        elif fn == "go.mod":
            m = re.search(r"^module\s+(\S+)", text, re.M)
            if m:
                facts.add("module", DET, _ev(rel, lines, _line(lines, r"^module\s")), path=os.path.dirname(rel) or ".", name=m.group(1).split("/")[-1])
            pk = sorted(set(re.findall(r"^\s+([\w./-]+\.[\w./-]+)\s+v[\w.+-]+", text, re.M)))
            if pk:
                facts.add("dependencies", DET, _ev(rel, lines, 1), file=rel, ecosystem="go", packages=pk)
        elif fn == "pom.xml":
            m = re.search(r"<artifactId>([^<]+)</artifactId>", re.sub(r"<parent>.*?</parent>", "", text, flags=re.S))
            if m:
                facts.add("module", DET, _ev(rel, lines, _line(lines, re.escape(m.group(0)))), path=os.path.dirname(rel) or ".", name=m.group(1))
            pk = sorted(set(f"{g}:{a}" for g, a in re.findall(r"<dependency>\s*<groupId>([^<]+)</groupId>\s*<artifactId>([^<]+)</artifactId>", text)))
            if pk:
                facts.add("dependencies", DET, _ev(rel, lines, _line(lines, r"<dependencies>")), file=rel, ecosystem="maven", packages=pk)
        elif fn.endswith(".prisma"):
            ds = re.search(r"datasource\s+\w+\s*\{[^}]*provider\s*=\s*\"(\w+)\"", text)
            tech = {"postgresql": "postgres", "postgres": "postgres", "mysql": "mysql", "sqlite": "sqlite", "mongodb": "mongodb", "sqlserver": "mssql", "cockroachdb": "postgres"}.get(ds.group(1) if ds else "", "sql")
            for m in re.finditer(r"^model\s+(\w+)\s*\{([^}]*)\}", text, re.M):
                s = text[:m.start()].count("\n") + 1
                fields = [{"name": f.group(1), "type": f.group(2)} for f in re.finditer(r"^\s*(\w+)\s+(\w+)", m.group(2), re.M) if not f.group(1).startswith("@@")]
                facts.add("schema", DET, _ev(rel, lines, s, s + m.group(0).count("\n")), file=rel, name=prisma_tables(idx).get(m.group(1).lower(), m.group(1)), fields=fields, schema_kind="model")
                facts.add("store_access", DET, _ev(rel, lines, s), file=rel, technology=tech, operation="model_definition", logical_name=prisma_tables(idx).get(m.group(1).lower(), m.group(1)))
        elif fn.startswith(".env") and not fn.endswith((".example", ".sample", ".template", ".dist", ".test", ".defaults")):
            for i, l in enumerate(lines, 1):
                m = re.match(r"\s*(?:export\s+)?([A-Z0-9_]+)\s*=\s*(.+)$", l)
                if m and PASSWORD_KEY_RX.search(m.group(1)) and _is_literal_secret(m.group(2)) and len(m.group(2).strip("'\" ")) > 3:
                    facts.add("weakness", DET, _ev(rel, lines, i), file=rel, weakness_kind="plaintext_credentials", name=f"{m.group(1)} committed in {fn}")
        elif fn.startswith("appsettings") and fn.endswith(".json"):
            for i, l in enumerate(lines, 1):
                m = re.search(r"\"([\w.]+)\"\s*:\s*\"([^\"]*(?:Password|Pwd)\s*=\s*([^;\"]+)[^\"]*)\"", l, re.I)
                if m and _is_literal_secret(m.group(3)):
                    facts.add("weakness", DET, _ev(rel, lines, i), file=rel, weakness_kind="plaintext_credentials", name=f"connection string {m.group(1)} embeds a password in {fn}")
    for d in sorted(projects):
        _compose_project(idx, facts, projects[d])
    for rel in idx.k8s_files:
        _k8s(idx, facts, rel)
    for rel in idx.tf_files:
        _terraform(idx, facts, rel)


def _link_hosts(value, hosts):
    """Service hostnames referenced by an environment value (URL host, host:port, bare host)."""
    v = str(value)
    out = []
    for h in hosts:
        if re.search(r"(?:^|[/@=\s,])" + re.escape(h) + r"(?:[:/.\s,]|$)", v):
            out.append(h)
    return out


REVERSE_PROXIES = ("traefik", "caddy", "nginx", "haproxy", "envoy")
PROXY_CONF_LINE_RX = re.compile(r"\b(proxy_pass|grpc_pass|uwsgi_pass|fastcgi_pass|server|reverse_proxy|to|address|url|backend)\b", re.I)


def _compose_rank(rel):
    """Base file first, then its override, then any other overlay (compose.deploy.yml, ...)."""
    fn = os.path.basename(rel)
    return (0 if re.fullmatch(r"(docker-)?compose\.ya?ml", fn) else 1 if ".override." in fn else 2, fn)


def _labels(svc):
    lab = svc.get("labels") or {}
    if isinstance(lab, list):
        lab = dict((str(e).split("=", 1) + [""])[:2] for e in lab)
    return {str(k).strip(): str(v).strip() for k, v in lab.items()} if isinstance(lab, dict) else {}


def _env(svc):
    env = svc.get("environment") or {}
    if isinstance(env, list):
        env = dict((str(e).split("=", 1) + [""])[:2] for e in env)
    return env if isinstance(env, dict) else {}


def _deps(svc):
    deps = svc.get("depends_on") or []
    return [str(d) for d in deps] if isinstance(deps, (list, dict)) else []


def _routed_by(labels, env):
    """Label- or environment-driven reverse proxy that routes this service (traefik, caddy-docker-proxy,
    nginx-proxy), or None."""
    if labels.get("traefik.enable", "").lower() != "false" and (labels.get("traefik.enable", "").lower() == "true" or any(re.match(r"traefik\.(http|tcp|udp)\.routers\.[^.]+\.rule$", k) for k in labels)):
        return "traefik"
    if any(k == "caddy" or k.startswith(("caddy.", "caddy_")) for k in labels):
        return "caddy"
    if "VIRTUAL_HOST" in env:
        return "nginx-proxy"
    return None


def _inside(idx, path):
    full = os.path.normpath(os.path.join(idx.root, path))
    return full if full == idx.root or full.startswith(idx.root + os.sep) else None


def _dockerfile_from(idx, dockerfile):
    full = _inside(idx, dockerfile) if dockerfile else None
    try:
        text = open(full, encoding="utf-8", errors="replace").read() if full else ""
    except OSError:
        return ""
    m = re.search(r"^\s*FROM\s+(?:--\S+\s+)?(\S+)", text, re.M | re.I)
    return m.group(1) if m else ""


def _proxy_kind(image, from_image):
    for img in (image, from_image):
        base = (img or "").split("@")[0].split(":")[0].split("/")[-1].lower()
        if base in ("nginx-proxy", "docker-gen"):
            return "nginx-proxy"
        if "caddy" in base and "docker-proxy" in (img or "").lower():
            return "caddy"
        k = next((k for k in REVERSE_PROXIES if base == k or base.startswith(k)), None)
        if k:
            return k
    return None


def _service_root(idx, base, build):
    """(code root, raw build context, Dockerfile path) of a compose `build:`. The code root is the
    Dockerfile's directory when it holds source files (context '.' with dockerfile src/Web/Dockerfile
    builds src/Web), else the build context."""
    if isinstance(build, str):
        ctx = os.path.normpath(os.path.join(base, build)).replace(os.sep, "/")
        return ctx, ctx, os.path.normpath(os.path.join(ctx, "Dockerfile")).replace(os.sep, "/")
    if not isinstance(build, dict):
        return None, None, None
    ctx = os.path.normpath(os.path.join(base, str(build.get("context", ".")))).replace(os.sep, "/")
    df = build.get("dockerfile")
    dockerfile = os.path.normpath(os.path.join(ctx, str(df) if isinstance(df, str) and df else "Dockerfile")).replace(os.sep, "/")
    root = ctx
    ddir = os.path.dirname(dockerfile)
    if isinstance(df, str) and ddir != ctx and ddir not in ("", ".") and any(p.startswith(ddir + "/") for p in idx.files):
        root = ddir
    return root, ctx, dockerfile


def _dockerfile_code_root(idx, ctx, dockerfile):
    """Narrow a shared build context to the directory a Dockerfile actually builds: the single directory
    named by its COPY/ADD sources or by the source file its CMD/ENTRYPOINT runs. None when not decidable."""
    full = _inside(idx, dockerfile) if dockerfile else None
    try:
        text = open(full, encoding="utf-8", errors="replace").read() if full else ""
    except OSError:
        return None
    pre = "" if ctx in ("", ".") else ctx + "/"
    cands = set()
    for m in re.finditer(r"^\s*(COPY|ADD|CMD|ENTRYPOINT)\s+(.+)$", text, re.M | re.I):
        args = m.group(2).strip()
        toks = re.findall(r"\"([^\"]+)\"", args) if args.startswith("[") else args.split()
        toks = [t for t in toks if not t.startswith("--")]
        if m.group(1).upper() in ("COPY", "ADD"):
            if re.search(r"--from=", args):
                continue
            for t in toks[:-1]:
                t = os.path.normpath(t).replace(os.sep, "/").strip("/")
                if t not in ("", ".") and not t.startswith("..") and any(p.startswith(pre + t + "/") for p in idx.files):
                    cands.add(t)
        else:
            for t in toks:
                t = os.path.normpath(t.split("=")[-1]).replace(os.sep, "/").lstrip("./")
                if "/" in t and (pre + t) in idx.files:
                    cands.add(os.path.dirname(t))
    if len(cands) != 1:
        return None
    return os.path.normpath(pre + cands.pop()).replace(os.sep, "/")


def _proxy_conf_targets(idx, base, svc, root_dir, names):
    """Service hosts named by a reverse proxy's configuration files (bind-mounted or in its build
    context): [(host, rel path, line)]."""
    paths = []
    for v in svc.get("volumes") or []:
        src = v.get("source") if isinstance(v, dict) and v.get("type") == "bind" else str(v).split(":")[0] if isinstance(v, str) else None
        if src and src.startswith((".", "/")) and not src.startswith("/var/run"):
            paths.append(os.path.normpath(os.path.join(base, src)).replace(os.sep, "/"))
    if root_dir:
        paths.append(root_dir)
    files = []
    for pth in paths:
        full = _inside(idx, pth) if pth not in ("", ".") else None
        if not full:
            continue
        if os.path.isfile(full):
            files.append(pth)
        elif os.path.isdir(full):
            for dp, dns, fns in os.walk(full):
                dns[:] = sorted(d for d in dns if not d.startswith("."))
                rd = os.path.relpath(dp, idx.root).replace(os.sep, "/")
                files += [f"{rd}/{f}" for f in sorted(fns) if re.search(r"(\.conf|\.template|\.cfg|\.ya?ml|Caddyfile)$", f)]
                if rd.count("/") - pth.count("/") >= 1:
                    dns[:] = []
    out = []
    for rel in sorted(set(files))[:40]:
        try:
            if os.path.getsize(os.path.join(idx.root, rel)) > 200_000:
                continue
            text = open(os.path.join(idx.root, rel), encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        for i, l in enumerate(text.splitlines(), 1):
            if l.lstrip().startswith("#") or not PROXY_CONF_LINE_RX.search(l):
                continue
            for h in _link_hosts(l, names):
                out.append((h, rel, i, text.splitlines() or [""]))
    return out


def _compose_project(idx, facts, files):
    """All compose files of one directory form one deployment project (base, override, overlays):
    a service is the merge of its entries, so ports published only in an override, or a build declared
    only in the base, apply to every entry of that service. Exposure covers published ports and
    routing through a published reverse proxy (traefik / caddy-docker-proxy labels, nginx-proxy
    VIRTUAL_HOST, or a proxy that depends_on, names in its environment, or proxies to the service)."""
    parsed = []
    for rel, text, lines in sorted(files, key=lambda f: _compose_rank(f[0])):
        try:
            doc = yaml.safe_load(text) or {}
        except yaml.YAMLError:
            facts.add("unresolved", DET, _ev(rel, lines, 1), file=rel, detail="compose file could not be parsed")
            continue
        services = doc.get("services") if isinstance(doc, dict) else None
        if isinstance(services, dict):
            parsed.append((rel, lines, doc, {str(k): v for k, v in services.items() if isinstance(v, dict)}))
    if not parsed:
        return
    base = os.path.dirname(parsed[0][0])
    names = sorted({n for _, _, _, svcs in parsed for n in svcs})
    merged = {}
    for rel, lines, _doc, svcs in parsed:
        for n, svc in sorted(svcs.items()):
            m = merged.setdefault(n, dict(build=None, image="", ports=[], labels={}, env={}, deps=[], svc=svc))
            if svc.get("build") is not None and m["build"] is None:
                m["build"] = svc["build"]; m["svc"] = svc
            if svc.get("image") and not m["image"]:
                m["image"] = str(svc["image"])
                if m["build"] is None:
                    m["svc"] = svc
            m["ports"] += [(str(p), rel) for p in (svc.get("ports") or [])]
            if svc.get("network_mode") == "host":
                m["ports"].append(("network_mode: host", rel))
            m["labels"].update(_labels(svc))
            m["env"].update(_env(svc))
            m["deps"] += [d for d in _deps(svc) if d not in m["deps"]]
    for n in names:
        m = merged[n]
        m["root"], m["build_context"], m["dockerfile"] = _service_root(idx, base, m["build"])
        m["tech"] = image_tech(m["image"]) if m["build"] is None else None
        m["proxy"] = _proxy_kind(m["image"], _dockerfile_from(idx, m["dockerfile"]) if m["build"] is not None else "")
        base_img = m["image"].split(":")[0].split("/")[-1].lower()
        m["infra"] = (not m["tech"]) and m["build"] is None and any(base_img == k or base_img.startswith(k) for k in INFRA_IMAGES)
        m["routed_by"] = _routed_by(m["labels"], m["env"])
    # a shared build context with different Dockerfiles: narrow each to the code its Dockerfile builds
    by_root = {}
    for n in names:
        if merged[n]["build"] is not None and not merged[n]["proxy"]:
            by_root.setdefault(merged[n]["root"], []).append(n)
    ambiguous = []
    for root_dir, group in sorted(by_root.items()):
        if len(group) < 2 or len({merged[n]["dockerfile"] for n in group}) < 2:
            continue
        for n in group:
            r = _dockerfile_code_root(idx, merged[n]["build_context"], merged[n]["dockerfile"])
            if r:
                merged[n]["root"] = r
        still = sorted(n for n in group if merged[n]["root"] == root_dir)
        if len(still) > 1:
            ambiguous.append((root_dir, still))
    # reverse proxies and what they forward to
    published = {n: bool(merged[n]["ports"]) for n in names}
    targets = {}             # proxy -> {service: (how, rel, line, lines)}
    for n in names:
        m = merged[n]
        if not m["proxy"] or m["proxy"] in ("traefik", "nginx-proxy") or (m["proxy"] == "caddy" and "docker-proxy" in m["image"].lower()):
            continue
        t = targets.setdefault(n, {})
        for k, v in sorted(m["env"].items(), key=lambda kv: str(kv[0])):
            for h in _link_hosts(v, [x for x in names if x != n]):
                t.setdefault(h, ("environment " + str(k), None, None, None))
        for d in m["deps"]:
            if d in merged and not merged[d]["tech"]:
                t.setdefault(d, ("depends_on", None, None, None))
        for h, crel, cline, clines in _proxy_conf_targets(idx, base, m["svc"], m["build_context"], [x for x in names if x != n]):
            t.setdefault(h, (f"proxy configuration {crel}", crel, cline, clines))
    label_proxies = {}
    for n in names:
        m = merged[n]
        kind = m["proxy"] if m["proxy"] in ("traefik", "nginx-proxy") else "caddy" if m["proxy"] == "caddy" and "docker-proxy" in m["image"].lower() else None
        if kind and published[n]:
            label_proxies.setdefault(kind, []).append(n)
    via, unresolved_proxy = {n: [] for n in names}, []
    for n in names:
        for p, rel in merged[n]["ports"]:
            msg = f"ports published in {rel}"
            if msg not in via[n]:
                via[n].append(msg)
        rb = merged[n]["routed_by"]
        if rb and label_proxies.get(rb) and not merged[n]["proxy"]:
            via[n].append(f"routed by {rb} proxy '{label_proxies[rb][0]}' (labels)" if rb != "nginx-proxy" else f"routed by nginx-proxy '{label_proxies[rb][0]}' (VIRTUAL_HOST)")
    for p in sorted(targets):
        if not published[p]:
            continue
        if not targets[p]:
            unresolved_proxy.append(p)
        for tgt, (how, _r, _l, _ls) in sorted(targets[p].items()):
            if tgt in via and not merged[tgt]["tech"]:
                via[tgt].append(f"reverse proxy '{p}' forwards to it ({how})")
    # emit per file, so every entry keeps its own evidence
    linked = set()
    for rel, lines, doc, svcs in parsed:
        _compose_networks(facts, rel, lines, doc, svcs)
        svc_start = _line(lines, r"^services\s*:") - 1
        info = {}
        for name in sorted(svcs):
            svc, m = svcs[name], merged[name]
            line = _line(lines, r"^\s{1,4}['\"]?" + re.escape(name) + r"['\"]?\s*:\s*(#.*)?$", svc_start)
            info[name] = line
            own_def = svc.get("build") is not None or bool(svc.get("image"))
            exposed = bool(via[name])
            common = dict(name=name, boundary_kind="container", source="compose", host=name, ports=[str(p) for p in (svc.get("ports") or [])], image=m["image"], exposed=exposed)
            if exposed:
                common["exposed_via"] = list(via[name])
            elif unresolved_proxy and not m["tech"] and not m["infra"] and not m["proxy"]:
                common["exposure_unresolved"] = True
            if m["routed_by"]:
                common["routed_by"] = m["routed_by"]
            if m["tech"]:
                if own_def:
                    facts.add("store_access", DET, _ev(rel, lines, line), file=rel, technology=m["tech"], operation="service_definition", logical_name=name, host=name)
                facts.add("boundary_hint", DET, _ev(rel, lines, line), holds_store=True, technology=m["tech"], context=None, **common)
            else:
                extra = {}
                if m["build"] is not None:
                    extra = dict(build_context=m["build_context"], dockerfile=m["dockerfile"])
                if m["proxy"]:
                    extra["proxy"] = m["proxy"]
                facts.add("boundary_hint", DET, _ev(rel, lines, line), context=m["root"], infra=m["infra"] or m["root"] is None, **extra, **common)
            for k, v in sorted(_env(svc).items(), key=lambda kv: str(kv[0])):
                if PASSWORD_KEY_RX.search(str(k)) and v not in (None, "") and _is_literal_secret(v):
                    facts.add("weakness", DET, _ev(rel, lines, _line(lines, r"\b" + re.escape(str(k)) + r"\b", line - 1, line)), file=rel, weakness_kind="plaintext_credentials", name=f"{k} set in compose service '{name}'")
        for name in sorted(svcs):
            seen = set()
            for k, v in sorted(_env(svcs[name]).items(), key=lambda kv: str(kv[0])):
                for h in _link_hosts(v, [x for x in names if x != name]):
                    if h not in seen:
                        seen.add(h)
                        facts.add("declared_link", DET, _ev(rel, lines, _line(lines, r"\b" + re.escape(str(k)) + r"\b", info[name] - 1, info[name])), file=rel, source_service=name, target_host=h, via=str(k))
            if name in targets:          # a reverse proxy forwards to the services it depends on / proxies to
                for d in _deps(svcs[name]):
                    if d in targets[name] and targets[name][d][0] == "depends_on" and d not in seen:
                        seen.add(d)
                        facts.add("declared_link", DET, _ev(rel, lines, _line(lines, r"^\s*-?\s*['\"]?" + re.escape(d) + r"['\"]?\s*:?\s*$", info[name], info[name])), file=rel, source_service=name, target_host=d, via="depends_on")
            linked |= {(name, h) for h in seen}
    for p in sorted(targets):
        for tgt, (how, crel, cline, clines) in sorted(targets[p].items()):
            if crel and (p, tgt) not in linked:
                facts.add("declared_link", DET, _ev(crel, clines, cline), file=crel, source_service=p, target_host=tgt, via="proxy configuration")
    for root_dir, group in ambiguous:
        rel, lines = parsed[0][0], parsed[0][1]
        facts.add("unresolved", DET, _ev(rel, lines, _line(lines, r"^\s{1,4}['\"]?" + re.escape(group[0]) + r"['\"]?\s*:", 0)), file=rel,
                  detail=f"compose services {', '.join(group)} are built from the same directory '{root_dir}' with different Dockerfiles; code under it cannot be attributed to one service")


def _compose_networks(facts, rel, lines, doc, services):
    """Declared compose networks are trust zones of the deployment view: one network_segment hint per
    network, listing the services attached to it. The implicit default network is not a zone."""
    members = {}
    for name in sorted(str(k) for k in services):
        svc = services[name]
        nets = svc.get("networks") if isinstance(svc, dict) else None
        for n in (sorted(str(k) for k in nets) if isinstance(nets, dict) else [str(x) for x in nets] if isinstance(nets, list) else []):
            members.setdefault(n, []).append(name)
    declared = doc.get("networks") if isinstance(doc.get("networks"), dict) else {}
    top = _line(lines, r"^networks\s*:")
    for net in sorted(members):
        line = _line(lines, r"^\s{1,4}['\"]?" + re.escape(net) + r"['\"]?\s*:", top - 1) if net in declared and top else 1
        facts.add("boundary_hint", DET, _ev(rel, lines, line), name=net, boundary_kind="network_segment", source="compose", members=sorted(members[net]), context=None)


def _k8s(idx, facts, rel):
    try:
        text = open(os.path.join(idx.root, rel), encoding="utf-8", errors="replace").read()
        docs = [d for d in yaml.safe_load_all(text) if isinstance(d, dict)]
    except (OSError, yaml.YAMLError):
        return
    lines = text.splitlines() or [""]
    service_names = sorted({str((d.get("metadata") or {}).get("name")) for d in docs if d.get("kind") == "Service"})
    public = set()
    for d in docs:
        if d.get("kind") == "Service" and (d.get("spec") or {}).get("type") in ("LoadBalancer", "NodePort"):
            sel = ((d.get("spec") or {}).get("selector") or {})
            public |= {str(v) for v in sel.values()}
        if d.get("kind") == "Ingress":
            public |= set(re.findall(r"(?:serviceName|name):\s*([\w-]+)", yaml.safe_dump(d.get("spec") or {})))
    for d in docs:
        kind = d.get("kind"); meta = d.get("metadata") or {}; name = str(meta.get("name") or "?")
        line = _line(lines, r"^\s*name:\s*['\"]?" + re.escape(name) + r"['\"]?\s*$")
        if kind in ("Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob"):
            spec = (d.get("spec") or {})
            tmpl = ((spec.get("jobTemplate") or {}).get("spec") or spec).get("template") or {}
            containers = [c for c in ((tmpl.get("spec") or {}).get("containers") or []) if isinstance(c, dict)]
            images = [str(c.get("image", "")) for c in containers]
            tech = next((t for t in (image_tech(i) for i in images) if t), None)
            labels = {str(v) for v in ((tmpl.get("metadata") or {}).get("labels") or {}).values()} | {name}
            exposed = bool(labels & public)
            envs = [e for c in containers for e in (c.get("env") or []) if isinstance(e, dict)]
            common = dict(name=name, boundary_kind="container", source="k8s", host=name, ports=[], image=images[0] if images else "", exposed=exposed)
            if tech:
                facts.add("store_access", DET, _ev(rel, lines, line), file=rel, technology=tech, operation="service_definition", logical_name=name, host=name)
                facts.add("boundary_hint", DET, _ev(rel, lines, line), holds_store=True, technology=tech, context=None, **common)
            else:
                ctx = _guess_context(idx, name, images)
                facts.add("boundary_hint", DET, _ev(rel, lines, line), context=ctx, infra=ctx is None,
                          env_hosts={str(e["name"]): str(e.get("value")) for e in envs if "value" in e and re.search(r"(ADDR|HOST|URL|URI|ENDPOINT)", str(e.get("name")))}, **common)
            seen = set()
            for e in envs:
                ename = str(e.get("name"))
                eline = _line(lines, r"name:\s*['\"]?" + re.escape(ename) + r"['\"]?\s*$", line - 1, line)
                if "value" in e:
                    if PASSWORD_KEY_RX.search(ename) and _is_literal_secret(e["value"]):
                        facts.add("weakness", DET, _ev(rel, lines, eline), file=rel, weakness_kind="plaintext_credentials", name=f"{ename} literal in {kind} {name}")
                    for h in _link_hosts(e["value"], [s for s in service_names if s != name]):
                        if h not in seen:
                            seen.add(h)
                            facts.add("declared_link", DET, _ev(rel, lines, eline), file=rel, source_service=name, target_host=h, via=ename)
        elif kind == "Service":
            facts.add("service_host", DET, _ev(rel, lines, line), host=name, file=rel, selector=sorted(str(v) for v in ((d.get("spec") or {}).get("selector") or {}).values()))


def _guess_context(idx, name, images):
    cands = [f"src/{name}", name, f"services/{name}", f"apps/{name}", f"cmd/{name}"]
    for img in images:
        b = img.split("/")[-1].split(":")[0]
        cands += [f"src/{b}", b, f"services/{b}"]
    return next((c for c in cands if any(p.startswith(c + "/") for p in idx.files)), None)


def _terraform(idx, facts, rel):
    try:
        text = open(os.path.join(idx.root, rel), encoding="utf-8", errors="replace").read()
    except OSError:
        return
    lines = text.splitlines() or [""]
    for m in re.finditer(r"^resource\s+\"(\w+)\"\s+\"([\w-]+)\"\s*\{", text, re.M):
        rtype, rname = m.group(1), m.group(2)
        if rtype not in TF_STORES:
            continue
        depth = 0; i = m.end() - 1
        while i < len(text):
            depth += text[i] == "{"; depth -= text[i] == "}"
            if depth == 0:
                break
            i += 1
        body = text[m.end():i]
        start = text[:m.start()].count("\n") + 1
        tech = TF_STORES[rtype]
        if tech is None:
            eng = re.search(r"\b(?:engine|database_version)\s*=\s*\"([\w-]+)", body)
            e = (eng.group(1) if eng else "").lower()
            tech = "postgres" if "postgres" in e else "mysql" if ("mysql" in e or "maria" in e or "aurora" == e) else "mssql" if "sqlserver" in e else "sql"
        enc = "unknown"
        em = re.search(r"\b(storage_encrypted|encrypted|at_rest_encryption_enabled|server_side_encryption_enabled)\s*=\s*(true|false)", body)
        if em:
            enc = "yes" if em.group(2) == "true" else "no"
        elif "server_side_encryption" in body or "kms_key" in body or "kms_master_key_id" in body:
            enc = "yes"
        elif rtype in ALWAYS_ENCRYPTED_AT_REST:
            enc = "yes"
        cleartext = next((f"{rtype}.{rname} {why}" for rx, why in CLEARTEXT_TRANSPORT.get(rtype, ()) if re.search(rx, body)), None)
        pub = bool(re.search(r"\bpublicly_accessible\s*=\s*true", body) or re.search(r"\bacl\s*=\s*\"public-read", body) or re.search(r"authorized_networks[^}]*0\.0\.0\.0/0", body, re.S))
        ident = re.search(r"\b(?:identifier|bucket|name|cluster_identifier|cluster_id|replication_group_id)\s*=\s*\"([^\"$]+)\"", body)
        logical = ident.group(1) if ident else rname
        facts.add("store_access", DET, _ev(rel, lines, start), file=rel, technology=tech, operation="service_definition", logical_name=logical, host=None, encryption_at_rest=enc, public=pub, iac="terraform")
        if pub:
            facts.add("weakness", DET, _ev(rel, lines, start), file=rel, weakness_kind="public_data_store", name=f"{rtype}.{rname} is publicly accessible")
        if enc == "no":
            facts.add("weakness", DET, _ev(rel, lines, start), file=rel, weakness_kind="unencrypted_data_store", name=f"{rtype}.{rname} has encryption at rest disabled")
        if cleartext:
            facts.add("weakness", DET, _ev(rel, lines, start), file=rel, weakness_kind="unencrypted_transport", name=cleartext)
