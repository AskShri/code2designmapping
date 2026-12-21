"""JavaScript GraphQL servers (Apollo Server, GraphQL Yoga, express-graphql, graphql-http): one HTTP entry
point per server. Its code is the resolver map: the file that defines `Query`/`Mutation` resolvers is the
handler, so everything those resolvers reach is reached by the endpoint."""
import re
from ..model import evidence
from .provided import _mask_comments, TEST_PATH_RX

DET = "graphql_js"
PKGS_RX = re.compile(r"['\"](@apollo/server(?:/[\w-]+)?|apollo-server(?:-[\w-]+)?|graphql-yoga|express-graphql|graphql-http(?:/[\w/-]+)?|mercurius)['\"]")
RESOLVER_RX = re.compile(r"\b(Query|Mutation|Subscription)\s*:\s*\{")
MOUNT_RX = re.compile(r"\b(\w+)\s*\.\s*(use|all|post)\(")
SERVER_ARG_RX = re.compile(r"\b(expressMiddleware|graphqlHTTP|createHandler|createYoga)\s*\(|\byoga\b")


def _call_args(text, open_at):
    """Text between the parenthesis at `open_at` and its match."""
    depth, i = 0, open_at
    while i < len(text):
        depth += {"(": 1, ")": -1}.get(text[i], 0)
        if depth == 0:
            return text[open_at + 1:i]
        i += 1
    return text[open_at + 1:]


def _yoga_endpoint(text):
    m = re.search(r"\bcreateYoga\(", text)
    pm = re.search(r"\bgraphqlEndpoint\s*:\s*['\"`]([^'\"`]+)", _call_args(text, m.end() - 1)) if m else None
    return pm.group(1) if pm else "/graphql"


def _resolver_files(idx):
    out = []
    for sf in sorted(idx.files.values(), key=lambda f: f.path):
        if sf.lang in ("javascript", "typescript", "tsx") and not TEST_PATH_RX.search(sf.path) and not re.search(r"['\"]@apollo/client", sf.text):
            n = len(RESOLVER_RX.findall(_mask_comments(sf.text, "javascript")))
            if n:
                out.append((n, sf.path))
    return out


def _nearest(resolvers, server_path):
    """Resolver files in the server's own package first (longest shared directory), then by resolver count."""
    sp = server_path.split("/")[:-1]
    def shared(p):
        pp, k = p.split("/")[:-1], 0
        while k < min(len(sp), len(pp)) and sp[k] == pp[k]:
            k += 1
        return k
    ranked = sorted(resolvers, key=lambda r: (-shared(r[1]), -r[0], r[1]))
    if not ranked:
        return []
    best = shared(ranked[0][1])
    return [p for _n, p in ranked if shared(p) == best]


def run(idx, facts):
    servers = []
    for sf in sorted(idx.files.values(), key=lambda f: f.path):
        if sf.lang not in ("javascript", "typescript", "tsx") or TEST_PATH_RX.search(sf.path) or not PKGS_RX.search(sf.text):
            continue
        text = _mask_comments(sf.text, "javascript")
        made = False
        for m in MOUNT_RX.finditer(text):                    # app.use('/graphql', expressMiddleware(server))
            args = _call_args(text, m.end() - 1)
            if not SERVER_ARG_RX.search(args):
                continue
            pm = re.match(r"\s*['\"`]([^'\"`]+)['\"`]\s*,", args)
            path = pm.group(1) if pm else _yoga_endpoint(text) if re.match(r"\s*\w+\.graphqlEndpoint\b", args) or re.search(r"\byoga\b|createYoga", args) else "/"
            servers.append((sf, sf.line_of_offset(m.start()), path, m.group(1)))
            made = True
        if made:
            continue
        m = re.search(r"\.applyMiddleware\(\s*\{([^}]*)\}", text)          # apollo-server-express 2/3
        if m:
            pm = re.search(r"\bpath\s*:\s*['\"`]([^'\"`]+)", m.group(1))
            servers.append((sf, sf.line_of_offset(m.start()), pm.group(1) if pm else "/graphql", None))
            continue
        if re.search(r"\bcreateYoga\(", text):
            servers.append((sf, sf.line_of_offset(re.search(r"\bcreateYoga\(", text).start()), _yoga_endpoint(text), None))
            continue
        m = re.search(r"\bstartStandaloneServer\(|\bnew\s+ApolloServer\(", text)
        if m and re.search(r"\bstartStandaloneServer\(|\.listen\(", text):
            servers.append((sf, sf.line_of_offset(m.start()), "/", None))
        elif re.search(r"['\"]mercurius['\"]", sf.text) and re.search(r"\.register\(\s*mercurius\b", text):
            mm = re.search(r"\.register\(\s*mercurius\b", text)
            servers.append((sf, sf.line_of_offset(mm.start()), "/graphql", None))
    if not servers:
        return
    all_resolvers = _resolver_files(idx)
    routers = {(r["file"], r["local"]) for r in facts.by_kind("router")}
    routed = {(e["file"], e["path"].rstrip("/") or "/") for e in facts.by_kind("entry_point")}
    for sf, line, path, recv in servers:
        if (sf.path, path.rstrip("/") or "/") in routed:
            continue                     # the route itself is already an entry point (app.all('/graphql', handler))
        resolvers = _nearest(all_resolvers, sf.path)
        if len(resolvers) > 1:           # several candidates: only the ones the server file imports, directly or not
            seen_, todo = {sf.path}, [sf]
            while todo:
                cur = todo.pop()
                for spec in sorted(set(re.findall(r"(?:from\s*|require\(\s*|import\(\s*|import\s+)['\"]([^'\"]+)['\"]", cur.text))):
                    tgt = idx.resolve(cur, spec) if spec.startswith((".", "@/", "~/", "src/")) else None
                    if tgt and tgt in idx.files and tgt not in seen_:
                        seen_.add(tgt); todo.append(idx.files[tgt])
            imported = [r for r in resolvers if r in seen_]
            resolvers = imported or resolvers[:1]
        ev = evidence(sf, line, None, DET)
        router = recv if recv and (sf.path, recv) in routers else "<graphql>"
        if router == "<graphql>" and (sf.path, "<graphql>") not in routers:
            facts.add("router", DET, ev, file=sf.path, local="<graphql>", own_prefix="", root=True)
            routers.add((sf.path, "<graphql>"))
        facts.add("entry_point", DET, ev, file=sf.path, protocol="http", method="POST", path=path, router=router, route_controls=[],
                  handler_scope="file", handler_file=resolvers[0] if resolvers else sf.path, api_style="graphql", resolvers=len(resolvers),
                  **({"handler_files": resolvers[1:]} if len(resolvers) > 1 else {}))
        routed.add((sf.path, path.rstrip("/") or "/"))
