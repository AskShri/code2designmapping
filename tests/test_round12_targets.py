"""Round 12: tables named inside a model's own methods, and outbound targets read from where they are configured."""
import os
from code2design.pipeline import analyze


def _write(root, files):
    for rel, text in files.items():
        p = os.path.join(root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as fh:
            fh.write(text)
    return str(root)


def _entities(ir):
    return {e["name"] for e in ir["entities"] if e["identity"][-1] == "outbound"}


def test_sqlalchemy_model_methods_name_their_table(tmp_path):
    root = _write(tmp_path, {
        "requirements.txt": "flask\nflask-sqlalchemy\npsycopg2\n",
        "app.py": "import sqlalchemy as sa\nimport sqlalchemy.orm as so\nfrom flask import Flask\nfrom flask_sqlalchemy import SQLAlchemy\n\n"
                  "app = Flask(__name__)\napp.config['SQLALCHEMY_DATABASE_URI'] = 'postgresql://db/app'\ndb = SQLAlchemy(app)\n\n\n"
                  "class Searchable:\n    @classmethod\n    def everything(cls):\n        return db.session.scalars(sa.select(cls))\n\n\n"
                  "class Post(Searchable, db.Model):\n    id: so.Mapped[int] = so.mapped_column(primary_key=True)\n\n\n"
                  "class User(db.Model):\n    id: so.Mapped[int] = so.mapped_column(primary_key=True)\n"
                  "    posts: so.WriteOnlyMapped['Post'] = so.relationship(back_populates='author')\n\n"
                  "    def posts_count(self):\n        query = sa.select(sa.func.count()).select_from(\n            self.posts.select().subquery())\n        return db.session.scalar(query)\n\n"
                  "    def touch(self):\n        db.session.add(self)\n\n\n"
                  "@app.route('/a')\ndef a():\n    return str(len(list(Post.everything())))\n\n\n"
                  "@app.route('/b/<int:id>')\ndef b(id):\n    u = db.session.get(User, id)\n    u.touch()\n    return str(u.posts_count())\n"})
    idx, facts, cg, ir = analyze(root)
    named = {(f["evidence"][0]["start_line"], f.get("logical_name")) for f in facts.by_kind("store_access") if f.get("method") in ("scalars", "scalar", "add")}
    assert {n for _l, n in named} == {"post", "user"}                  # select(cls) in a mixin, self.posts.select(), add(self)
    assert all(s.get("logical_name") for s in ir["stores"])            # no unnamed table is left


def test_fetch_of_a_bundled_file_and_url_passed_by_callers(tmp_path):
    root = _write(tmp_path, {
        "package.json": '{"dependencies": {"react": "18", "react-scripts": "5"}}',
        "src/constants.js": "export const API_BASE_URL = process.env.REACT_APP_API_BASE_URL || 'http://localhost:8080/api';\n",
        "src/api.js": "import { API_BASE_URL } from './constants';\n\nconst request = (options) => {\n  return fetch(options.url, options).then(r => r.json());\n};\n\n"
                      "export function polls(page, size) {\n  return request({ url: API_BASE_URL + '/polls?page=' + page + '&size=' + size, method: 'GET' });\n}\n\n"
                      "export function me() {\n  return request({ url: API_BASE_URL + '/user/me', method: 'GET' });\n}\n",
        "src/og.js": "const font = fetch(new URL('./assets/Inter.ttf', import.meta.url)).then(r => r.arrayBuffer());\nexport default font;\n"})
    idx, facts, cg, ir = analyze(root)
    hosts = {f.get("host") for f in facts.by_kind("outbound_call")}
    # the callers' URL; a loopback default does not replace the env var (round 13); the bundled font is no call
    assert hosts == {"env:REACT_APP_API_BASE_URL"}
    assert not any("Unresolved" in n for n in _entities(ir))


def test_grpc_targets_through_a_helper_and_local_test_clients(tmp_path):
    root = _write(tmp_path, {
        "svc/go.mod": "module example.com/svc\n\ngo 1.22\n\nrequire google.golang.org/grpc v1.60.0\n",
        "svc/main.go": 'package main\n\nimport (\n\t"context"\n\t"os"\n\n\t"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"\n\t"google.golang.org/grpc"\n\t"google.golang.org/grpc/credentials/insecure"\n)\n\n'
                       'func mustMapEnv(target *string, key string) {\n\t*target = os.Getenv(key)\n}\n\n'
                       'func mustConn(ctx context.Context, conn **grpc.ClientConn, addr string) {\n\tvar err error\n\t*conn, err = grpc.NewClient(addr,\n\t\tgrpc.WithTransportCredentials(insecure.NewCredentials()))\n\t_ = err\n}\n\n'
                       'func main() {\n\tvar collectorAddr string\n\tvar collectorConn *grpc.ClientConn\n\tctx := context.Background()\n'
                       '\tmustMapEnv(&collectorAddr, "COLLECTOR_SERVICE_ADDR")\n\tmustConn(ctx, &collectorConn, collectorAddr)\n'
                       '\t_, _ = otlptracegrpc.New(ctx, otlptracegrpc.WithGRPCConn(collectorConn))\n}\n',
        "rec/requirements.txt": "grpcio\n",
        "rec/client.py": "import sys\nimport grpc\n\nif __name__ == '__main__':\n    port = sys.argv[1]\n    channel = grpc.insecure_channel('localhost:' + port)\n",
        "ad/pom.xml": "<project><dependencies><dependency><groupId>io.grpc</groupId><artifactId>grpc-netty</artifactId></dependency></dependencies></project>",
        "ad/src/main/java/a/Client.java": 'package a;\nimport io.grpc.ManagedChannel;\nimport io.grpc.ManagedChannelBuilder;\npublic class Client {\n'
                                          '  private final ManagedChannel ch;\n  private Client(String host, int port) {\n    this.ch =\n        ManagedChannelBuilder.forAddress(host, port)\n            .usePlaintext().build();\n  }\n'
                                          '  public static void main(String[] args) {\n    final String host = args.length > 1 ? args[1] : "localhost";\n    new Client(host, 9555);\n  }\n}\n'})
    ents = _entities(analyze(root)[3])
    assert not any("Unresolved" in n for n in ents)
    assert "OTLP collector" in ents


def test_blazor_client_calling_its_own_origin(tmp_path):
    root = _write(tmp_path, {
        "Web/Web.csproj": '<Project Sdk="Microsoft.NET.Sdk.BlazorWebAssembly"></Project>',
        "Web/Program.cs": "var builder = WebAssemblyHostBuilder.CreateDefault(args);\nbuilder.Services.AddHttpClient<TodoClient>(client =>\n{\n"
                          "    client.BaseAddress = new Uri(builder.HostEnvironment.BaseAddress);\n});\nawait builder.Build().RunAsync();\n",
        "Web/TodoClient.cs": 'public class TodoClient(HttpClient client)\n{\n    public async Task<bool> Add(string title)\n    {\n'
                             '        var response = await client.PostAsJsonAsync("todos", new { title });\n        return response.IsSuccessStatusCode;\n    }\n}\n'})
    idx, facts, cg, ir = analyze(root)
    assert not list(facts.by_kind("outbound_call")) and not any("Unresolved" in n for n in _entities(ir))
