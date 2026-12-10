"""JavaScript GraphQL servers (Apollo Server, GraphQL Yoga, express-graphql, graphql-http): one HTTP entry
point per server. Its code is the resolver map: the file that defines `Query`/`Mutation` resolvers is the
handler, so everything those resolvers reach is reached by the endpoint."""
import re
from ..model import evidence
from .provided import _mask_comments, TEST_PATH_RX

DET = "graphql_js"
PKGS_RX = re.compile(r"['\"](@apollo/server(?:/[\w-]+)?|apollo-server(?:-[\w-]+)?|graphql-yoga|express-graphql|graphql-http(?:/[\w/-]+)?|mercurius)['\"]")
RESOLVER_RX = re.compile(r"\b(Query|Mutation|Subscription)\s*:\s*\{")
MOUNT_RX = re.compile(r"\b(\w+)\s*\.\s*(?:use|all|post)\(\s*(?:['\"`]([^'\"`]+)['\"`]\s*,)?[^;]*?\b(expressMiddleware|graphqlHTTP|createHandler|yoga\b|createYoga)\b", re.S)


def _resolver_files(idx):
    out = []
    for sf in sorted(idx.files.values(), key=lambda f: f.path):
        if sf.lang in ("javascript", "typescript", "tsx") and not TEST_PATH_RX.search(sf.path):
            n = len(RESOLVER_RX.findall(_mask_comments(sf.text, "javascript")))
            if n:
                out.append((-n, sf.path))
    return [p for _n, p in sorted(out)]


def run(idx, facts):
    servers = []
    for sf in sorted(idx.files.values(), key=lambda f: f.path):
        if sf.lang not in ("javascript", "typescript", "tsx") or TEST_PATH_RX.search(sf.path) or not PKGS_RX.search(sf.text):
            continue
        text = _mask_comments(sf.text, "javascript")
        made = False
        for m in MOUNT_RX.finditer(text):                    # app.use('/graphql', expressMiddleware(server))
            servers.append((sf, sf.line_of_offset(m.start()), m.group(2) or "/", m.group(1)))
            made = True
        if made:
            continue
        m = re.search(r"\.applyMiddleware\(\s*\{([^}]*)\}", text)          # apollo-server-express 2/3
        if m:
            pm = re.search(r"\bpath\s*:\s*['\"`]([^'\"`]+)", m.group(1))
            servers.append((sf, sf.line_of_offset(m.start()), pm.group(1) if pm else "/graphql", None))
            continue
        m = re.search(r"\bcreateYoga\(\s*\{?([^}]*)", text)
        if m:
            pm = re.search(r"\bgraphqlEndpoint\s*:\s*['\"`]([^'\"`]+)", m.group(1))
            servers.append((sf, sf.line_of_offset(m.start()), pm.group(1) if pm else "/graphql", None))
            continue
        m = re.search(r"\bstartStandaloneServer\(|\bnew\s+ApolloServer\(", text)
        if m and re.search(r"\bstartStandaloneServer\(|\.listen\(", text):
            servers.append((sf, sf.line_of_offset(m.start()), "/", None))
        elif re.search(r"['\"]mercurius['\"]", sf.text) and re.search(r"\.register\(\s*mercurius\b", text):
            mm = re.search(r"\.register\(\s*mercurius\b", text)
            servers.append((sf, sf.line_of_offset(mm.start()), "/graphql", None))
    if not servers:
        return
    resolvers = _resolver_files(idx)
    routers = {(r["file"], r["local"]) for r in facts.by_kind("router")}
    for sf, line, path, recv in servers:
        ev = evidence(sf, line, None, DET)
        router = recv if recv and (sf.path, recv) in routers else "<graphql>"
        if router == "<graphql>" and (sf.path, "<graphql>") not in routers:
            facts.add("router", DET, ev, file=sf.path, local="<graphql>", own_prefix="", root=True)
            routers.add((sf.path, "<graphql>"))
        facts.add("entry_point", DET, ev, file=sf.path, protocol="http", method="POST", path=path, router=router, route_controls=[],
                  handler_scope="file", handler_file=resolvers[0] if resolvers else sf.path, api_style="graphql", resolvers=len(resolvers))
        if len(resolvers) > 1:
            facts.add("unresolved", DET, ev, file=sf.path, detail=f"GraphQL resolvers are spread over {len(resolvers)} files; reach is taken from {resolvers[0]} only")
