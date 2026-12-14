"""JavaScript / TypeScript detector (function-style code): Express-family routing (apps, routers,
mounts, mount tables, chained and anonymous routers, fastify plugins), middleware as controls,
store clients and models, outbound HTTP and SDK clients, gRPC, schemas, secrets and weaknesses.
Class/decorator frameworks (NestJS, TypeORM repositories) are handled in nest.py.
Coverage statement: route paths that are literals or constants (same file or imported), arrays of
those, and templates over them; other paths, and handlers that are not functions or references, are
reported as `unresolved` facts. Routers built in loops over non-literal tables are reported as
unresolved by synthesis. Facts that take part in ordering carry `order` = [line, column].
"""
import json, os, re
from ..model import classify_control, _OPTIONAL_ARGS_RX, is_secret_name, evidence, join_path
from ..index import walk, JS_LANGS
from .common import prisma_tables, sql_operation, sql_table, sql_schema, host_of_url, is_local, looks_like_secret_literal, grpc_service_name, manifest_engine

DET = "js@0.5"
HTTP_VERBS = {"get", "post", "put", "patch", "delete", "all", "head", "options"}
HTTP_CLIENT_PKGS = {"axios", "got", "node-fetch", "superagent", "undici", "request", "request-promise", "ky", "cross-fetch", "isomorphic-fetch", "needle", "phin"}

STORE_PKGS = {
    "pg": "postgres", "pg-promise": "postgres", "postgres": "postgres", "@vercel/postgres": "postgres",
    "mysql": "mysql", "mysql2": "mysql", "mariadb": "mysql",
    "sqlite3": "sqlite", "better-sqlite3": "sqlite", "sqlite": "sqlite",
    "mssql": "mssql", "tedious": "mssql",
    "mongoose": "mongodb", "mongodb": "mongodb", "monk": "mongodb",
    "redis": "redis", "ioredis": "redis", "connect-redis": "redis", "bull": "redis", "bullmq": "redis", "bee-queue": "redis",
    "memcached": "memcached", "memjs": "memcached",
    "@elastic/elasticsearch": "elasticsearch", "elasticsearch": "elasticsearch",
    "kafkajs": "kafka", "kafka-node": "kafka", "node-rdkafka": "kafka",
    "amqplib": "rabbitmq", "amqp": "rabbitmq", "rascal": "rabbitmq",
    "@aws-sdk/client-sqs": "sqs", "@aws-sdk/client-s3": "s3", "@aws-sdk/lib-storage": "s3", "@aws-sdk/client-dynamodb": "dynamodb", "@aws-sdk/lib-dynamodb": "dynamodb",
    "@google-cloud/storage": "gcs", "@google-cloud/pubsub": "unknown", "connect-mongo": "mongodb", "@keyv/mongo": "mongodb", "@langchain/mongodb": "mongodb", "@langchain/langgraph-checkpoint-mongodb": "mongodb",
    "@prisma/client": "sql", "sequelize": "sql", "typeorm": "sql", "knex": "sql", "objection": "sql", "drizzle-orm": "sql", "mikro-orm": "sql",
}
SDK_PKGS = {  # package -> (service name, host, kind)
    "stripe": ("Stripe API", "api.stripe.com", "system"), "twilio": ("Twilio API", "api.twilio.com", "system"),
    "@sendgrid/mail": ("SendGrid API", "api.sendgrid.com", "system"), "mailgun-js": ("Mailgun API", "api.mailgun.net", "system"), "mailgun.js": ("Mailgun API", "api.mailgun.net", "system"),
    "nodemailer": ("SMTP mail relay", None, "system"), "postmark": ("Postmark API", "api.postmarkapp.com", "system"),
    "openai": ("OpenAI API", "api.openai.com", "llm_api"), "@anthropic-ai/sdk": ("Anthropic API", "api.anthropic.com", "llm_api"), "@google/generative-ai": ("Google Gemini API", "generativelanguage.googleapis.com", "llm_api"), "@aws-sdk/client-bedrock-runtime": ("AWS Bedrock", None, "llm_api"), "cohere-ai": ("Cohere API", "api.cohere.ai", "llm_api"), "@langchain/openai": ("OpenAI API", "api.openai.com", "llm_api"), "@langchain/anthropic": ("Anthropic API", "api.anthropic.com", "llm_api"), "@langchain/google-genai": ("Google Gemini API", "generativelanguage.googleapis.com", "llm_api"), "@langchain/groq": ("Groq API", "api.groq.com", "llm_api"), "@huggingface/inference": ("Hugging Face Inference API", "api-inference.huggingface.co", "llm_api"), "@google-cloud/vertexai": ("Google Vertex AI", None, "llm_api"), "@lob/lob-typescript-sdk": ("Lob API", "api.lob.com", "system"), "@googleapis/drive": ("Google Drive API", "www.googleapis.com", "system"), "@googleapis/sheets": ("Google Sheets API", "sheets.googleapis.com", "system"),
    "aws-sdk": ("AWS SDK (v2)", None, "system"), "@aws-sdk/client-ses": ("AWS SES", None, "system"), "@aws-sdk/client-sns": ("AWS SNS", None, "system"), "@aws-sdk/client-secrets-manager": ("AWS Secrets Manager", None, "system"), "@aws-sdk/client-lambda": ("AWS Lambda", None, "system"),
    "firebase-admin": ("Firebase", None, "system"), "firebase": ("Firebase", None, "system"), "@google-cloud/vision": ("Google Cloud Vision", None, "system"), "@google-cloud/translate": ("Google Cloud Translate", None, "system"),
    "@slack/web-api": ("Slack API", "slack.com", "system"), "@octokit/rest": ("GitHub API", "api.github.com", "system"), "octokit": ("GitHub API", "api.github.com", "system"),
    "algoliasearch": ("Algolia API", None, "system"), "cloudinary": ("Cloudinary API", "api.cloudinary.com", "system"), "pusher": ("Pusher API", None, "system"),
    "paypal-rest-sdk": ("PayPal API", "api.paypal.com", "system"), "@paypal/checkout-server-sdk": ("PayPal API", "api.paypal.com", "system"), "braintree": ("Braintree API", None, "system"),
    "@sentry/node": ("Sentry", None, "system"), "newrelic": ("New Relic", None, "system"), "dd-trace": ("Datadog", None, "system"), "@opentelemetry/exporter-trace-otlp-http": ("OTLP collector", None, "system"),
    "lob": ("Lob API", "api.lob.com", "system"), "twitter": ("Twitter API", "api.twitter.com", "system"), "twitter-lite": ("Twitter API", "api.twitter.com", "system"), "instagram-node": ("Instagram API", None, "system"), "node-foursquare": ("Foursquare API", None, "system"), "lastfm": ("Last.fm API", None, "system"), "steam-web": ("Steam API", None, "system"), 
    # identity-token verification SDKs: verifyIdToken fetches the provider's signing keys (Google's certificates, Apple's JWKS)
    "google-auth-library": ("Google Identity (OAuth2)", "www.googleapis.com", "system"), "apple-signin-auth": ("Apple Sign In", "appleid.apple.com", "system"),
    "googleapis": ("Google APIs", "www.googleapis.com", "system"), "@googlemaps/google-maps-services-js": ("Google Maps API", "maps.googleapis.com", "system"),
}
# SDK methods that run locally (no call to the provider): webhook signature verification
LOCAL_SDK_OPS = {"stripe": ("webhooks.constructEvent", "webhooks.constructEventAsync", "webhooks.signature.verifyHeader"),
                 "svix": ("verify",), "@octokit/webhooks": ("verify", "verifyAndReceive")}
# SDK client methods that run in-process and send nothing to the provider (building a URL, setting credentials,
# checking a token against keys already held): not an outbound call
OFFLINE_SDK_OPS = {"google-auth-library": ("generateAuthUrl", "generateCodeVerifier", "generateCodeVerifierAsync", "setCredentials", "on",
                                           "verifySignedJwtWithCerts", "verifySignedJwtWithCertsAsync", "computeExpiry"),
                   "apple-signin-auth": ("getAuthorizationUrl", "getClientSecret")}
IDP_RX = re.compile(r"^passport-(?P<p>[a-z0-9-]+)$")
GRPC_PKGS = {"@grpc/grpc-js", "grpc"}
READ_OPS = {"find", "findOne", "findById", "findMany", "findUnique", "findFirst", "paginate", "findAndCountAll", "findAll", "findByPk", "findOneAndUpdate", "get", "hget", "hgetall", "mget", "lrange", "smembers", "query", "select", "aggregate", "count", "countDocuments", "exists", "scan", "search", "all", "first", "where", "read", "getItem", "getObject", "listObjects", "receiveMessage", "lindex", "zrange", "keys", "exec"}
WRITE_OPS = {"save", "create", "insert", "insertOne", "insertMany", "update", "updateOne", "updateMany", "findByIdAndUpdate", "upsert", "set", "hset", "hmset", "mset", "lpush", "rpush", "sadd", "zadd", "incr", "incrby", "decr", "del", "delete", "deleteOne", "deleteMany", "findOneAndDelete", "findByIdAndDelete", "remove", "destroy", "run", "put", "putItem", "putObject", "deleteObject", "upload", "sendMessage", "publish", "send", "produce", "expire", "setex", "add", "bulkCreate", "truncate", "drop"}

REPO_FACTORIES = ("getRepository", "getMongoRepository", "getTreeRepository", "getCustomRepository")
KNEX_WRITES = ("insert", "update", "del", "delete", "truncate", "increment", "decrement", "upsert", "merge")
KNEX_LINKS = READ_OPS | WRITE_OPS | {"from", "into", "table", "first", "pluck", "returning", "orderBy", "limit", "offset", "join", "leftJoin", "groupBy", "whereIn", "andWhere", "orWhere"}
AWS_READ_VERBS = ("Get", "List", "Query", "Scan", "Receive", "Head", "Describe", "BatchGet", "TransactGet", "Select")
SECRET_LITERAL_RX = re.compile(r"^\s*['\"]?(\w*(?:secret|password|passwd|api_?key|private_?key|token)\w*)['\"]?\s*:\s*(['\"`])([^'\"`]{6,})\2", re.I)
APP_FACTORIES = ("express", "fastify", "Fastify", "polka", "restify.createServer", "new Hono", "Hono", "new Koa", "Koa", "jsonServer.create")
FUNC_NODES = ("arrow_function", "function_expression", "function")
ROUTERISH = ("app", "router", "server", "api", "routes", "fastify", "r")
SERVER_PKGS = ("express", "fastify", "koa", "@koa/router", "koa-router", "hono", "restify", "@hapi/hapi", "polka", "json-server")
ROUTER_FILE_RX = re.compile(r"(Router\(|\.route\(\s*['\"`/]|(?<![.\w])(\w*[rR]oute[rs]?\w*|app|server|fastify)\.(get|post|put|patch|delete)\(\s*(?:['\"`][/*]|/))")
FASTIFY_PROVIDERS = {"@fastify/swagger-ui", "fastify-swagger-ui", "@fastify/swagger", "fastify-swagger", "@fastify/static", "fastify-static", "@fastify/oauth2", "fastify-oauth2"}
FASTIFY_PLUGINS = {"@fastify/rate-limit": "rate_limit", "fastify-rate-limit": "rate_limit", "@fastify/helmet": "security_headers", "fastify-helmet": "security_headers",
                   "@fastify/cors": "cors", "fastify-cors": "cors", "@fastify/bearer-auth": "authn", "fastify-bearer-auth": "authn"}


def run(idx, facts):
    for sf in idx.files.values():
        if sf.lang in JS_LANGS and not sf.is_test:
            _JsFile(idx, sf, facts).run()


def _txt(sf, node):
    return re.sub(r"\s+", "", sf.node_text(node)) if node is not None else ""


def _str(sf, node):
    if node is not None and node.type in ("string", "template_string"):
        return sf.node_text(node)[1:-1]
    return None


def _callee_parts(text):
    """'Router().use' -> ('Router', ['use']); 'a.b.c' -> ('a', ['b', 'c']); chains keep head root + tail names."""
    if "(" in text:
        head = text.split("(")[0]; tail = text.rsplit(")", 1)[-1].lstrip(".")
        parts = [p for p in re.split(r"[.?!]+", head) if p]
        return (parts[0], parts[1:] + [p for p in re.split(r"[.?!]+", tail) if p]) if parts else (None, [])
    parts = [p for p in re.split(r"[.?!]+", text) if p]
    return (parts[0], parts[1:]) if parts else (None, [])


def _in_function(node):
    p = node.parent
    while p is not None:
        if p.type in FUNC_NODES + ("function_declaration", "method_definition", "generator_function_declaration"):
            return True
        p = p.parent
    return False


def _secret_condition(sf, node):
    """True when `node` runs only if a secret is configured (`if (process.env.WEBHOOK_SECRET) { verify }`)."""
    p = node.parent
    while p is not None and p.type not in FUNC_NODES + ("function_declaration", "method_definition", "program"):
        if p.type == "if_statement":
            c = p.child_by_field_name("condition")
            if c is not None and re.search(r"secret|process\.env|config", sf.node_text(c), re.I):
                return True
        p = p.parent
    return False


def _swallowed(sf, node):
    """True when `node` sits in a try whose catch neither rethrows nor returns: a failed check falls through."""
    p = node.parent
    while p is not None and p.type not in FUNC_NODES + ("function_declaration", "method_definition", "program"):
        if p.type == "try_statement":
            h = p.child_by_field_name("handler")
            if h is not None and not re.search(r"\b(throw|return)\b|\.status\(\s*4\d\d|\.code\(\s*4\d\d|res\.sendStatus\(\s*4", sf.node_text(h)):
                return True
        p = p.parent
    return False


def _in_condition(node):
    p = node.parent
    while p is not None and p.type not in ("program",) + FUNC_NODES + ("function_declaration", "method_definition"):
        if p.type in ("if_statement", "ternary_expression", "conditional_expression"):
            return True
        p = p.parent
    return False


def _object_pairs(sf, obj):
    out = {}
    for pr in obj.named_children:
        if pr.type == "pair":
            out[sf.node_text(pr.child_by_field_name("key")).strip("'\"")] = pr.child_by_field_name("value")
    return out


def _object_fields(sf, obj):
    fields = []
    for pr in obj.named_children:
        if pr.type == "pair":
            v = pr.child_by_field_name("value")
            typ = re.sub(r"\s+", "", sf.node_text(v)[:40]).split("(")[0].split(",")[0][:30] if v is not None else ""
            fields.append({"name": sf.node_text(pr.child_by_field_name("key")).strip("'\""), "type": typ or "unknown"})
        elif pr.type == "shorthand_property_identifier":
            fields.append({"name": sf.node_text(pr), "type": "unknown"})
    return fields


def _args(node):
    """Named children of an argument list or array, without comments (a comment is not an argument)."""
    return [c for c in node.named_children if c.type != "comment"] if node is not None else []


def _pos(sf, node):
    """Source position [line, column] of a node: orders facts that share a line (one call, one chain)."""
    return [sf.line(node), node.start_point[1] + 1]


def _unwrap(node):
    while node is not None and node.type in ("await_expression", "parenthesized_expression", "as_expression", "non_null_expression", "satisfies_expression", "type_assertion"):
        node = node.named_children[0] if node.named_children else None
    return node


FUNC_ALL = ("arrow_function", "function_expression", "function", "function_declaration", "generator_function_declaration", "generator_function", "method_definition")
SCOPE_NODES = FUNC_ALL + ("statement_block", "program", "class_body", "for_statement", "for_in_statement", "catch_clause", "switch_body")


def _params(sf, fn):
    """Parameter names of a function node (destructured parameters give '')."""
    ps = fn.child_by_field_name("parameters")
    if ps is None:
        p = fn.child_by_field_name("parameter")       # x => ...
        return [sf.node_text(p)] if p is not None else []
    out = []
    for c in ps.named_children:
        if c.type == "comment":
            continue
        q = c.child_by_field_name("pattern") if c.type in ("required_parameter", "optional_parameter") else c
        q = q.child_by_field_name("left") if q is not None and q.type == "assignment_pattern" else q
        out.append(sf.node_text(q) if q is not None and q.type == "identifier" else "")
    return out


def _same(a, b):
    return a is not None and b is not None and (a.type, a.start_byte, a.end_byte) == (b.type, b.start_byte, b.end_byte)


def _strip_comments(sf):
    """File text with comments blanked out (positions kept)."""
    cuts = sorted((n.start_byte, n.end_byte) for n in walk(sf.tree.root_node) if n.type == "comment")
    if not cuts:
        return sf.text
    b = sf.text.encode("utf-8", errors="replace")
    out, last = [], 0
    for s, e in cuts:
        out.append(b[last:s]); out.append(b" " * (e - s)); last = e
    out.append(b[last:])
    return b"".join(out).decode("utf-8", errors="replace")


class _Module:
    """What a JS/TS module declares at top level and what it exports, as syntax nodes."""
    def __init__(self, sf):
        self.sf = sf
        self.decls, self.exports = {}, {}
        self.star_sources = []          # export * from './x': every named export of that module
        for st in sf.tree.root_node.named_children:
            self._stmt(st)

    def _declare(self, node):
        sf, names = self.sf, []
        if node.type in ("lexical_declaration", "variable_declaration"):
            for d in node.named_children:
                if d.type == "variable_declarator" and d.child_by_field_name("name") is not None and d.child_by_field_name("name").type == "identifier":
                    nm = sf.node_text(d.child_by_field_name("name"))
                    self.decls[nm] = d.child_by_field_name("value")
                    names.append(nm)
        elif node.type in ("function_declaration", "generator_function_declaration", "class_declaration", "abstract_class_declaration", "class"):
            nm = node.child_by_field_name("name")
            if nm is not None:
                self.decls[sf.node_text(nm)] = node
                names.append(sf.node_text(nm))
        return names

    def _stmt(self, st):
        sf = self.sf
        if st.type == "export_statement":
            decl, val = st.child_by_field_name("declaration"), st.child_by_field_name("value")
            default = sf.node_text(st).startswith("export default")
            if decl is not None:
                names = self._declare(decl)
                for nm in names:
                    self.exports[nm] = self.decls[nm]
                if default:
                    self.exports["default"] = decl
            elif val is not None:
                self.exports["default"] = val
            else:
                src = st.child_by_field_name("source")
                if src is not None and not any(c.type in ("export_clause", "namespace_export") for c in st.named_children):
                    self.star_sources.append(sf.node_text(src).strip("'\"`"))
                for c in walk(st):
                    if c.type == "export_specifier":
                        nm, al = c.child_by_field_name("name"), c.child_by_field_name("alias")
                        if nm is not None:
                            self.exports[sf.node_text(al if al is not None else nm)] = ("from", sf.node_text(src).strip("'\"`"), sf.node_text(nm)) if src is not None else ("ref", sf.node_text(nm))
            return
        if st.type in ("lexical_declaration", "variable_declaration", "function_declaration", "generator_function_declaration", "class_declaration", "abstract_class_declaration"):
            self._declare(st)
            return
        if st.type == "expression_statement" and st.named_children and st.named_children[0].type == "assignment_expression":
            a = st.named_children[0]
            left = re.sub(r"\s+", "", sf.node_text(a.child_by_field_name("left")))
            v = a.child_by_field_name("right")
            if left == "module.exports":
                self.exports["default"] = v
                if v is not None and v.type == "object":
                    for pr in v.named_children:
                        if pr.type == "pair":
                            self.exports.setdefault(sf.node_text(pr.child_by_field_name("key")).strip("'\""), pr.child_by_field_name("value"))
                        elif pr.type == "shorthand_property_identifier":
                            self.exports.setdefault(sf.node_text(pr), ("ref", sf.node_text(pr)))
                        elif pr.type == "method_definition" and pr.child_by_field_name("name") is not None:
                            self.exports.setdefault(sf.node_text(pr.child_by_field_name("name")), pr)
            else:
                m = re.match(r"^(?:module\.)?exports\.(\w+)$", left)
                if m:
                    self.exports[m.group(1)] = v

    def value(self, name):
        """The syntax node a name stands for: an export (by name, or 'default'), else a top-level declaration;
        identifiers and export specifiers are followed within the module."""
        v = self.exports.get(name, self.decls.get(name))
        for _ in range(4):
            if isinstance(v, tuple):
                v = self.decls.get(v[1]) if v[0] == "ref" else None
                continue
            u = _unwrap(v)
            if u is not None and u.type == "identifier" and self.sf.node_text(u) in self.decls and not _same(self.decls[self.sf.node_text(u)], v):
                v = self.decls[self.sf.node_text(u)]
                continue
            break
        return None if isinstance(v, tuple) else v


def _module_lookup(idx, mod, name, depth=0):
    """(source file, node) that `name` exported by module `mod` stands for, following re-exports, imports
    and require() into other modules. ('default' is the module's default export.)"""
    if mod is None or depth > 4:
        return None, None
    sf = mod.sf
    v = mod.exports.get(name)
    if v is None and name != "default":
        v = mod.decls.get(name)
    if v is None and name != "default" and name in sf.bindings and name not in mod.decls:
        v = ("ref", name)
    if v is None and name != "default":
        for src in mod.star_sources:                     # export * from './http.js'
            tgt = idx.resolve(sf, src)
            f, r = _module_lookup(idx, _module(idx, tgt), name, depth + 1) if tgt else (None, None)
            if r is not None:
                return f, r
    for _ in range(6):
        if isinstance(v, tuple):
            if v[0] == "from":
                tgt = idx.resolve(sf, v[1])
                return _module_lookup(idx, _module(idx, tgt), v[2], depth + 1) if tgt else (None, None)
            local = v[1]
            if local in mod.decls:
                v = mod.decls[local]; continue
            if local in sf.bindings:
                tgt = idx.resolve(sf, sf.bindings[local])
                if not tgt:
                    return None, None
                m2 = _module(idx, tgt)
                f, r = _module_lookup(idx, m2, local, depth + 1)
                return (f, r) if r is not None else _module_lookup(idx, m2, "default", depth + 1)
            return None, None
        u = _unwrap(v)
        if u is not None and u.type == "identifier" and sf.node_text(u) != name and (sf.node_text(u) in mod.decls or sf.node_text(u) in sf.bindings):
            v = ("ref", sf.node_text(u)); name = sf.node_text(u); continue
        if u is not None and _is_require(u):
            member = None
            if u.type == "member_expression":
                member = sf.node_text(u.child_by_field_name("property")); u = _unwrap(u.child_by_field_name("object"))
            a = _args(u.child_by_field_name("arguments"))
            tgt = idx.resolve(sf, _str(sf, a[0])) if a and a[0].type == "string" else None
            return _module_lookup(idx, _module(idx, tgt), member or "default", depth + 1) if tgt else (None, None)
        break
    return (sf.path, v) if v is not None else (None, None)


def _module(idx, path):
    cache = idx.__dict__.setdefault("_js_modules", {})
    if path not in cache:
        sf = idx.files.get(path)
        cache[path] = _Module(sf) if sf is not None and sf.lang in JS_LANGS else None
    return cache[path]


_ROUTER_CTOR_RX = re.compile(r"^(?:express\.Router|Router|KoaRouter|[\w.]+\.Router|require\(['\"](?:@koa/router|koa-router)['\"]\))$")
_APP_CTOR_RX = re.compile(r"^(?:express|fastify|Fastify|polka|Koa|Hono|restify\.createServer|require\(['\"](?:express|fastify|polka)['\"]\))$")


# Router classes other packages export that extend koa-router (same get/post/use/prefix/routes API):
# koa-swagger-decorator's `new SwaggerRouter(routerOpts, swaggerOpts)`.
LIB_ROUTER_CLASSES = {"koa-swagger-decorator": {"SwaggerRouter"}}


def _import_original(sf, local):
    """The exported name an ES import binds to `local` (`import { A as b }` -> 'A'), 'default' for a default
    import, '*' for a namespace import, else None."""
    cache = sf.__dict__.setdefault("_js_import_original", None)
    if cache is None:
        cache = sf._js_import_original = {}
        for n in walk(sf.tree.root_node):
            if n.type == "import_specifier":
                nm, al = n.child_by_field_name("name"), n.child_by_field_name("alias")
                if nm is not None:
                    cache[sf.node_text(al if al is not None else nm)] = sf.node_text(nm)
            elif n.type == "identifier" and n.parent is not None and n.parent.type == "import_clause":
                cache[sf.node_text(n)] = "default"
            elif n.type == "identifier" and n.parent is not None and n.parent.type == "namespace_import":
                cache[sf.node_text(n)] = "*"
            elif n.type == "variable_declarator":
                # const ns = require('pkg') -> '*'; const X = require('pkg').Member -> 'Member'
                nm, v = n.child_by_field_name("name"), _unwrap(n.child_by_field_name("value"))
                if nm is None or nm.type != "identifier" or v is None:
                    continue
                member = None
                if v.type == "member_expression" and _unwrap(v.child_by_field_name("object")) is not None:
                    member = sf.node_text(v.child_by_field_name("property"))
                    v = _unwrap(v.child_by_field_name("object"))
                if v is not None and v.type == "call_expression" and _txt(sf, v.child_by_field_name("function")) == "require":
                    ra = _args(v.child_by_field_name("arguments"))
                    if ra and ra[0].type == "string":
                        cache.setdefault(sf.node_text(nm), member or "*")
        for m in re.finditer(r"\{([^{}]*)\}\s*=\s*require\(\s*['\"][^'\"]+['\"]\s*\)", sf.text):   # const { A: b } = require('x')
            for part in m.group(1).split(","):
                bits = [x.strip() for x in part.split(":")]
                if bits[0] and re.match(r"^[\w$]+$", bits[-1]):
                    cache.setdefault(bits[-1], bits[0])
    return cache.get(local)


def _lib_router_class(sf, ct):
    """True when a constructor names a library's koa-router subclass through its import binding
    (`import { SwaggerRouter as R } from 'koa-swagger-decorator'; new R()`, or `ns.SwaggerRouter`)."""
    ct = re.sub(r"\s+", "", ct or "")
    if not re.match(r"^[\w$]+(\.[\w$]+)?$", ct):
        return False
    root, _, member = ct.partition(".")
    classes = LIB_ROUTER_CLASSES.get(sf.bindings.get(root))
    if not classes:
        return False
    orig = _import_original(sf, root)
    if member:
        return orig in ("*", "default") and member in classes
    return orig in classes


def _ctor_kind(sf, v):
    """'router' for Router() / express.Router() / new Router(), 'app' for express() / new Koa(), else None."""
    v = _unwrap(v)
    while v is not None and v.type == "await_expression" and v.named_children:
        v = _unwrap(v.named_children[0])
    inner = v
    while inner is not None and inner.type == "call_expression":     # Router().use(a).get(...): the innermost call
        f_ = inner.child_by_field_name("function")
        obj = _unwrap(f_.child_by_field_name("object")) if f_ is not None and f_.type == "member_expression" else None
        if obj is not None and obj.type in ("call_expression", "new_expression"):
            inner = obj
        else:
            break
    if inner is None or inner.type not in ("call_expression", "new_expression"):
        return None
    c = inner.child_by_field_name("constructor") if inner.type == "new_expression" else inner.child_by_field_name("function")
    ct = re.sub(r"\s+", "", sf.node_text(c)) if c is not None else ""
    if _ROUTER_CTOR_RX.match(ct) or (inner.type == "new_expression" and _lib_router_class(sf, ct)):
        return "router"
    return "app" if _APP_CTOR_RX.match(ct) else None


def _innermost_fn(node):
    p = node.parent
    while p is not None and p.type not in FUNC_ALL:
        p = p.parent
    return p


def _factory_routers(idx, path):
    """Router objects built inside functions of a file (router factories: `export function adminRoutes() {
    const router = Router(); ...; return router }`): {(fn start, fn end): (local, key)}. The key is the local
    name, or `local@line` when several functions of the file build a router under the same local name, so
    that each factory's router (and the routes registered on it) stays apart."""
    cache = idx.__dict__.setdefault("_js_factory_routers", {})
    if path in cache:
        return cache[path]
    sf, found = idx.files.get(path), []
    if sf is not None and sf.lang in JS_LANGS:
        for d in walk(sf.tree.root_node):
            if d.type != "variable_declarator":
                continue
            nm = d.child_by_field_name("name")
            if nm is None or nm.type != "identifier" or _ctor_kind(sf, d.child_by_field_name("value")) != "router":
                continue
            found.append((_innermost_fn(d), sf.node_text(nm), sf.line(d)))   # fn None: a module-level router
    counts = {}
    for _fn, local, _line in found:     # a module-level router of the same name counts too: it keeps the plain name
        counts[local] = counts.get(local, 0) + 1
    out = {}
    for fn, local, line in found:
        if fn is None:
            continue
        out.setdefault((fn.start_byte, fn.end_byte), (local, f"{local}@{line}" if counts[local] > 1 else local))
    cache[path] = out
    return out


def _odm_of(idx, f):
    """The ODM a model-defining file uses: 'dynamodb' (dynamoose), 'mongodb' (mongoose), else None. A file that
    defines its models on a connection imported from a project module (`import { db } from '../db'`, db.ts calling
    mongoose.createConnection) takes the ODM of that module."""
    def direct(x, text):
        vals = x.bindings.values()
        if "dynamoose" in vals:
            return "dynamodb"
        return "mongodb" if "mongoose" in vals or (text and "mongoose" in x.text) else None
    t = direct(f, True)
    if t:
        return t
    hops = set()
    for spec in f.bindings.values():
        tgt = idx.resolve(f, spec)
        if tgt and tgt != f.path and tgt in idx.files and idx.files[tgt].lang in JS_LANGS:
            t2 = direct(idx.files[tgt], False)   # the imported module must bind the ODM itself
            if t2:
                hops.add(t2)
    return hops.pop() if len(hops) == 1 else None


def _factory_shape(idx, path, fn):
    """What calling the function `fn` (in file `path`) gives: ('router', child_local) when its body builds a
    router (child_local None for an anonymous or app object), else None (a middleware factory)."""
    fn = _unwrap(fn)
    sf = idx.files.get(path) if path else None
    if fn is None or sf is None or fn.type not in FUNC_ALL:
        return None
    hit = _factory_routers(idx, path).get((fn.start_byte, fn.end_byte))
    if hit:
        return "router", hit[1]
    body = fn.child_by_field_name("body")
    for c in walk(body) if body is not None else ():
        if c.type in ("call_expression", "new_expression") and _innermost_fn(c) is fn and _ctor_kind(sf, c):
            return "router", None
    return None


def _imported_value(idx, sf, local, member=None):
    """(module file, syntax node) that an imported local (or local.member) stands for, else (target, None).
    A named import is looked up by its own name first, then as the default export."""
    spec = sf.bindings.get(local)
    tgt = idx.resolve(sf, spec) if spec else None
    if not tgt or tgt == sf.path:
        return None, None
    mod = _module(idx, tgt)
    if mod is None:
        return tgt, None
    if member:
        f, v = _module_lookup(idx, mod, member)
        if v is None:
            f, d = _module_lookup(idx, mod, "default")
            d = _unwrap(d)
            if d is not None and d.type == "object":
                v = _object_pairs(idx.files[f], d).get(member)
        return (f or tgt), v
    for nm in (local, "default"):
        f, v = _module_lookup(idx, mod, nm)
        if v is not None:
            return f, v
    return tgt, None


_APP_TYPE_RX = re.compile(r"^:\s*(?:express\.)?(?:Application|Express)\s*$")


def _typed_app_param(sf, fn):
    """The first parameter of `fn` when it is a plain identifier typed as the Express application itself
    (`function register(app: express.Application)`), else None."""
    ps = fn.child_by_field_name("parameters") if fn is not None else None
    first = next((c for c in ps.named_children if c.type != "comment"), None) if ps is not None else None
    if first is None or first.type not in ("required_parameter", "optional_parameter"):
        return None
    pat, ty = first.child_by_field_name("pattern"), first.child_by_field_name("type")
    if pat is None or pat.type != "identifier" or ty is None or not _APP_TYPE_RX.match(sf.node_text(ty)):
        return None
    return sf.node_text(pat)


def _typed_app_key(sf, fn):
    """Router key of a typed-application parameter: one per function (`app@line`), so that each register
    function of a file is mounted by its own callers."""
    p = _typed_app_param(sf, fn)
    return f"{p}@{sf.line(fn)}" if p else None


def _registers_on(sf, fn, param):
    body = fn.child_by_field_name("body")
    rx = re.compile(r"^" + re.escape(param) + r"\.(get|post|put|patch|delete|head|options|all|route|register|addHook|use)$")
    return body is not None and any(c.type == "call_expression" and rx.match(_txt(sf, c.child_by_field_name("function"))) for c in walk(body))


_REGISTER_RX = re.compile(r"\.register\(\s*(?:(?:fp|fastifyPlugin)\(\s*)?(?:require\(\s*['\"]([^'\"]+)['\"]\s*\)|([A-Za-z_$][\w$]*))")


def _plugin_targets(idx):
    """Files that some file loads with fastify.register(...) (directly, through fp(), or with @fastify/autoload)."""
    if not hasattr(idx, "_js_plugin_targets"):
        out = set()
        for path in sorted(idx.files):
            sf = idx.files[path]
            if sf.lang not in JS_LANGS or ".register(" not in sf.text:
                continue
            for m in _REGISTER_RX.finditer(sf.text):
                spec = m.group(1) or sf.bindings.get(m.group(2) or "")
                if spec in ("@fastify/autoload", "fastify-autoload"):
                    for d in re.findall(r"dir\s*:\s*(?:path\.)?(?:join|resolve)\(\s*(?:__dirname|import\.meta\.dirname)\s*,\s*['\"]([^'\"]+)['\"]", sf.text):
                        base = os.path.normpath(os.path.join(os.path.dirname(path), d)).replace(os.sep, "/").lstrip("./")
                        out |= {f for f in idx.files if f.startswith(base + "/") and idx.files[f].lang in JS_LANGS}
                    continue
                t = idx.resolve(sf, spec) if spec else None
                if t:
                    out.add(t)
        idx._js_plugin_targets = out
    return idx._js_plugin_targets


def _decl_entries(sf, st):
    """(name, value node or declaration node) pairs that a statement declares."""
    if st.type == "export_statement":
        d = st.child_by_field_name("declaration")
        return _decl_entries(sf, d) if d is not None else []
    if st.type in ("lexical_declaration", "variable_declaration"):
        out = []
        for d in st.named_children:
            nm = d.child_by_field_name("name") if d.type == "variable_declarator" else None
            if nm is not None and nm.type == "identifier":
                out.append((sf.node_text(nm), d))
            elif nm is not None and nm.type in ("object_pattern", "array_pattern"):    # destructured: declared, value unknown
                out += [(sf.node_text(c), c) for c in walk(nm) if c.type in ("shorthand_property_identifier_pattern", "identifier") and c.parent is not None and c.parent.type != "pair_pattern" or
                        (c.type == "identifier" and c.parent is not None and c.parent.type == "pair_pattern" and _same(c.parent.child_by_field_name("value"), c))]
        return out
    if st.type in ("function_declaration", "generator_function_declaration", "class_declaration", "abstract_class_declaration"):
        nm = st.child_by_field_name("name")
        return [(sf.node_text(nm), st)] if nm is not None else []
    return []


def _is_require(v):
    v = _unwrap(v)
    while v is not None and v.type == "member_expression":     # require('./x').default
        v = _unwrap(v.child_by_field_name("object"))
    return v is not None and v.type == "call_expression" and v.child_by_field_name("function") is not None and v.child_by_field_name("function").type == "identifier" and \
        v.child_by_field_name("function").text == b"require"


def _class_method(idx, path, cls, method, depth=0):
    """(file, class) that defines `method` for project class `cls`, following `extends` within the project."""
    mod = _module(idx, path)
    node = mod.decls.get(cls) if mod is not None else None
    if node is None or depth > 4 or node.type not in ("class_declaration", "abstract_class_declaration", "class"):
        return None
    body = node.child_by_field_name("body")
    sf = mod.sf
    for c in (body.named_children if body is not None else []):
        if c.type == "method_definition" and c.child_by_field_name("name") is not None and sf.node_text(c.child_by_field_name("name")) == method:
            return path, cls
    h = next((c for c in node.children if c.type == "class_heritage"), None)
    m = re.search(r"extends\s+([\w$]+)", sf.node_text(h)) if h is not None else None
    if not m:
        return None
    base = m.group(1)
    if base in mod.decls:
        return _class_method(idx, path, base, method, depth + 1)
    f, v = _imported_value(idx, sf, base)
    v = _unwrap(v)
    if f and v is not None and v.child_by_field_name("name") is not None:
        return _class_method(idx, f, idx.files[f].node_text(v.child_by_field_name("name")), method, depth + 1)
    return None


def _destructured_require(node):
    """A name bound by `const { a } = require('./x')`."""
    p = node.parent
    while p is not None and p.type not in ("variable_declarator", "statement_block", "program"):
        p = p.parent
    return p is not None and p.type == "variable_declarator" and not _same(p, node) and _is_require(p.child_by_field_name("value"))


def _scope_value(sf, name, at):
    """Like _scope_decl, but the nearest declaration *or assignment* (`x = ...`) of `name` before `at` in the
    innermost scope that has one: `let user; user = await User.findById(id); user.save()`."""
    p = at.parent
    while p is not None:
        if p.type in FUNC_ALL and name in _params(sf, p):
            return True, None
        if p.type in ("statement_block", "program", "switch_case", "switch_default"):
            best, declared = None, False
            for st in p.named_children:
                if st.start_byte > at.start_byte:
                    if p.type == "program" and not declared:
                        for nm, d in _decl_entries(sf, st):
                            if nm == name:
                                best, declared = d, True
                    break
                for nm, d in _decl_entries(sf, st):
                    if nm == name:
                        best, declared = d, True
                if st.type == "expression_statement" and st.named_children and st.named_children[0].type == "assignment_expression":
                    a = st.named_children[0]
                    if a.child_by_field_name("left") is not None and sf.node_text(a.child_by_field_name("left")) == name:
                        best = a
            if declared or best is not None:
                if best is None:
                    return True, None
                if best.type == "variable_declarator":
                    v = best.child_by_field_name("value")
                elif best.type == "assignment_expression":
                    v = best.child_by_field_name("right")
                elif best.type in ("function_declaration", "generator_function_declaration", "class_declaration", "abstract_class_declaration"):
                    v = best
                else:
                    v = None
                return (False, None) if _is_require(v) or _destructured_require(best) else (True, v)
        p = p.parent
    return False, None


def _fn_target(idx, sf, node, depth=0):
    """(source file, function node) a reference names: a same-file function, or one a project module exports."""
    node = _unwrap(node)
    if node is None or depth > 3:
        return None
    if node.type in FUNC_ALL:
        return sf, node
    if node.type == "identifier":
        name = sf.node_text(node)
        found, v = _scope_decl(sf, name, node)
        if found:
            v = _unwrap(v)
            return (sf, v) if v is not None and v.type in FUNC_ALL else None
        f, v = _imported_value(idx, sf, name)
        v = _unwrap(v)
        return (idx.files[f], v) if v is not None and v.type in FUNC_ALL else None
    if node.type == "member_expression":
        obj, prop = node.child_by_field_name("object"), node.child_by_field_name("property")
        if obj is not None and obj.type == "identifier" and prop is not None:
            f, v = _imported_value(idx, sf, sf.node_text(obj), sf.node_text(prop))
            v = _unwrap(v)
            return (idx.files[f], v) if v is not None and v.type in FUNC_ALL else None
    return None


INSTANCE_WRITES = ("save", "remove", "delete", "deleteOne", "updateOne", "update", "destroy")
_NOT_INSTANCE = ("count", "countDocuments", "exists", "distinct", "deleteOne", "deleteMany", "updateMany", "estimatedDocumentCount", "find", "findAll", "findMany", "aggregate")


def _model_value(idx, sf, v, models, depth=0):
    """(logical name, technology) of the model instance an expression yields: Model.findOne(...), new Model(...),
    a local typed that way, or the result of a helper (same file or imported) that returns such an instance."""
    v = _unwrap(v)
    if v is None or depth > 4:
        return None
    if v.type == "new_expression":
        c = v.child_by_field_name("constructor")
        return models.get(sf.node_text(c).split(".")[0]) if c is not None else None
    if v.type == "call_expression":
        f = v.child_by_field_name("function")
        root, members = _callee_parts(_txt(sf, f))
        if root in models:
            if members and (members[0] in READ_OPS or members[0] in ("create", "findOrCreate")) and members[-1] not in _NOT_INSTANCE and members[0] not in _NOT_INSTANCE:
                return models[root]
            return None
        hit = _fn_target(idx, sf, f)
        if hit:
            fsf, fn = hit
            return _returned_model(idx, fsf, fn, models if fsf is sf else _file_models(idx, fsf.path), depth + 1)
        return None
    if v.type == "identifier":
        found, d = _scope_value(sf, sf.node_text(v), v)
        return _model_value(idx, sf, d, models, depth + 1) if found and d is not None else None
    return None


def _returned_model(idx, sf, fn, models, depth=0):
    body = fn.child_by_field_name("body")
    if body is None:
        return None
    rets = [body] if body.type != "statement_block" else []
    for r in walk(body) if body.type == "statement_block" else ():
        if r.type == "return_statement" and r.named_children:
            q = r.parent
            while q is not None and q.type not in FUNC_ALL:
                q = q.parent
            if _same(q, fn):
                rets.append(r.named_children[0])
    hits = set()
    for r in rets:
        u = _unwrap(r)
        if u is None or u.type in ("null", "undefined") or sf.node_text(u) in ("null", "undefined"):
            continue
        m = _model_value(idx, sf, u, models, depth + 1)
        if m is None:
            return None
        hits.add(m)
    return hits.pop() if len(hits) == 1 else None


class _NoFacts:
    def add(self, *a, **k):
        return None

    def by_kind(self, kind):
        return []


def _file_models(idx, path):
    """Model locals of another module (its own model definitions and imported models), computed once."""
    cache = idx.__dict__.setdefault("_js_file_models", {})
    if path not in cache:
        cache[path] = {}
        sf = idx.files.get(path)
        if sf is not None and sf.lang in JS_LANGS:
            jf = _JsFile(idx, sf, _NoFacts())
            jf._cross_file_locals(); jf._models()
            cache[path] = dict(jf.model_locals)
    return cache[path]


ENGINE_OF = {"pg": "postgres", "postgres": "postgres", "postgresql": "postgres", "pg-native": "postgres", "mysql": "mysql", "mysql2": "mysql", "mariadb": "mysql",
             "sqlite": "sqlite", "sqlite3": "sqlite", "better-sqlite3": "sqlite", "mssql": "mssql", "tedious": "mssql"}
_ENGINE_RX = re.compile(r"\b(?:client|dialect)\s*:\s*['\"]([\w-]+)['\"]")


def _file_engine(idx, path):
    """SQL engine a knex `client` or Sequelize `dialect` option names in a file, else None."""
    cache = idx.__dict__.setdefault("_js_file_engine", {})
    if path not in cache:
        sf = idx.files.get(path)
        hits = {ENGINE_OF[m.group(1)] for m in _ENGINE_RX.finditer(sf.text) if m.group(1) in ENGINE_OF} if sf is not None and ("knex" in sf.text or "equelize" in sf.text) else set()
        cache[path] = sorted(hits)[0] if len(hits) == 1 else None
    return cache[path]


def _is_code_value(idx, sf, v, depth=0):
    """True when a module value is project code (a function, a class with no package base, an instance of
    such a class, an object made of those); False when it comes from a package (new Pool()); None when unknown."""
    v = _unwrap(v)
    if v is None or depth > 3:
        return None
    t = v.type
    if t in FUNC_ALL:
        return True
    if t in ("class_declaration", "class", "abstract_class_declaration"):
        h = next((c for c in v.children if c.type == "class_heritage"), None)
        if h is None:
            return True
        m = re.search(r"extends\s+([\w$]+)", sf.node_text(h))
        base = m.group(1) if m else None
        if not base:
            return None
        spec = sf.bindings.get(base)
        if spec and not spec.startswith("."):
            return None                  # extends a package class (sequelize Model, ...): may be a model
        return True if not spec else (True if idx.resolve(sf, spec) else None)
    if t == "new_expression":
        c = v.child_by_field_name("constructor")
        name = sf.node_text(c) if c is not None else ""
        mod = _module(idx, sf.path)
        if mod is not None and name in mod.decls and mod.decls[name] is not None and mod.decls[name].type in ("class_declaration", "class", "abstract_class_declaration"):
            return _is_code_value(idx, sf, mod.decls[name], depth + 1)
        spec = sf.bindings.get(name.split(".")[0])
        if spec and not spec.startswith(".") and not idx.resolve(sf, spec):
            return False
        if spec:
            f, cv = _imported_value(idx, sf, name.split(".")[0])
            return _is_code_value(idx, idx.files[f], cv, depth + 1) if cv is not None else None
        return None
    if t == "object":
        vals = []
        for pr in v.named_children:
            if pr.type == "pair":
                vals.append(_is_code_value(idx, sf, pr.child_by_field_name("value"), depth + 1))
            elif pr.type == "shorthand_property_identifier":
                mod = _module(idx, sf.path)
                vals.append(_is_code_value(idx, sf, mod.decls.get(sf.node_text(pr)), depth + 1) if mod is not None else None)
            elif pr.type == "method_definition":
                vals.append(True)
            else:
                vals.append(None)
        return True if vals and all(x is True for x in vals) else (False if any(x is False for x in vals) else None)
    if t == "identifier":
        mod = _module(idx, sf.path)
        d = mod.decls.get(sf.node_text(v)) if mod is not None else None
        return _is_code_value(idx, sf, d, depth + 1) if d is not None else None
    return None


def _scope_decl(sf, name, at):
    """The declaration of `name` visible at node `at`, walking out through enclosing blocks and functions:
    in a block, the last declaration before `at` (at module level, any declaration). -> (found, value node):
    found is False when nothing in the file declares it; the value is None for a parameter or a declaration
    without initialiser. A function or class declaration is its own value."""
    p = at.parent
    while p is not None:
        if p.type in FUNC_ALL and name in _params(sf, p):
            return True, None
        if p.type in ("statement_block", "program", "switch_case", "switch_default"):
            best = None
            # per-block index name -> [(statement start, declaration)], built once (one-line bundles have thousands)
            cache = sf.__dict__.setdefault("_js_block_decls", {})
            bkey = (p.start_byte, p.end_byte, p.type)
            if bkey not in cache:
                ix = {}
                for st in p.named_children:
                    for nm, d in _decl_entries(sf, st):
                        ix.setdefault(nm, []).append((st.start_byte, d))
                cache[bkey] = ix
            for st_start, d in cache[bkey].get(name, ()):
                if p.type != "program" and st_start > at.start_byte:
                    break
                if best is None or p.type != "program" or d.start_byte <= at.start_byte:
                    best = d
            if best is not None:
                v = best.child_by_field_name("value") if best.type == "variable_declarator" else (best if best.type in FUNC_ALL + ("class_declaration", "abstract_class_declaration") else None)
                return (False, None) if _is_require(v) or _destructured_require(best) else (True, v)     # a require() binding is an import
        if p.type in ("for_in_statement", "for_statement", "catch_clause"):
            if re.search(r"\b" + re.escape(name) + r"\b", sf.node_text(p.child_by_field_name("left") or p.child_by_field_name("initializer") or p.child_by_field_name("parameter") or p)[:80]) and p.type != "for_statement":
                return True, None
        p = p.parent
    return False, None


def _static_object(idx, sf, node, depth=0):
    """(file, object literal node) an expression denotes: a literal, a constant bound to one (here or imported, a
    default export included), or a property of such an object."""
    node = _unwrap(node)
    if node is None or depth > 6:
        return None
    if node.type == "object":
        return (sf, node)
    if node.type == "identifier":
        name = sf.node_text(node)
        found, v = _scope_decl(sf, name, node)
        if found:
            return _static_object(idx, sf, v, depth + 1) if v is not None and v.type not in FUNC_ALL else None
        tgt, v = _imported_value(idx, sf, name)
        if v is not None:
            return _static_object(idx, idx.files[tgt], v, depth + 1)
        if tgt and tgt in idx.files:                 # import config from './config' with `export default { ... }`
            tsf = idx.files[tgt]
            for c in tsf.tree.root_node.children:
                if c.type == "export_statement" and "default" in [x.type for x in c.children]:
                    val = c.child_by_field_name("value") or next((x for x in c.named_children if x.type == "object"), None)
                    return _static_object(idx, tsf, val, depth + 1) if val is not None else None
        return None
    if node.type == "member_expression":
        base = _static_object(idx, sf, node.child_by_field_name("object"), depth + 1)
        prop = node.child_by_field_name("property")
        if base is None or prop is None:
            return None
        return _static_object(idx, base[0], _object_pairs(base[0], base[1]).get(sf.node_text(prop)), depth + 1)
    return None


def _static_strings(idx, sf, node, depth=0):
    """The literal strings an expression denotes: a string; a template whose substitutions are constants; an
    identifier or `Obj.key` bound to a constant (same file or imported); an array or `+` of those. None when
    any part is not static."""
    node = _unwrap(node)
    if node is None or depth > 5:
        return None
    t = node.type
    if t == "string":
        return [sf.node_text(node)[1:-1]]
    if t == "template_string":
        out = ""
        for c in node.children:
            if c.type == "template_substitution":
                e = c.named_children[0] if c.named_children else None
                v = _static_strings(idx, sf, e, depth + 1)
                if not v or len(v) != 1:
                    return None
                out += v[0]
            elif c.type != "`":
                out += sf.node_text(c)
        return [out]
    if t == "array":
        out = []
        for c in _args(node):
            v = _static_strings(idx, sf, c, depth + 1)
            if v is None:
                return None
            out += v
        return out or None
    if t == "binary_expression" and sf.node_text(node.child_by_field_name("operator") or node).strip() == "+":
        a = _static_strings(idx, sf, node.child_by_field_name("left"), depth + 1)
        b = _static_strings(idx, sf, node.child_by_field_name("right"), depth + 1)
        return [a[0] + b[0]] if a and b and len(a) == 1 and len(b) == 1 else None
    if t == "identifier":
        name = sf.node_text(node)
        found, v = _scope_decl(sf, name, node)
        if found:
            return _static_strings(idx, sf, v, depth + 1) if v is not None and v.type not in FUNC_ALL else None
        tgt, v = _imported_value(idx, sf, name)
        return _static_strings(idx, idx.files[tgt], v, depth + 1) if v is not None else None
    if t == "member_expression":
        obj, prop = _unwrap(node.child_by_field_name("object")), node.child_by_field_name("property")
        if obj is not None and prop is not None:      # config.api.prefix: walk object literals, across imports
            base = _static_object(idx, sf, obj, depth + 1)
            if base is not None:
                pv = _object_pairs(base[0], base[1]).get(sf.node_text(prop))
                got = _static_strings(idx, base[0], pv, depth + 1) if pv is not None else None
                if got:
                    return got
        if obj is not None and prop is not None and obj.type == "this":
            fv = _this_field_value(sf, node, sf.node_text(prop))
            return _static_strings(idx, sf, fv, depth + 1) if fv is not None else None
        if obj is None or prop is None or obj.type != "identifier":
            return None
        oname, pname = sf.node_text(obj), sf.node_text(prop)
        found, v = _scope_decl(sf, oname, obj)
        if found:
            v = _unwrap(v)
            if v is not None and v.type == "object":
                pv = _object_pairs(sf, v).get(pname)
                return _static_strings(idx, sf, pv, depth + 1) if pv is not None else None
            if v is not None and v.type == "enum_declaration":
                m = re.search(r"\b" + re.escape(pname) + r"\s*=\s*['\"]([^'\"]*)['\"]", sf.node_text(v))
                return [m.group(1)] if m else None
            return None
        tgt, v = _imported_value(idx, sf, oname, pname)
        if v is not None:
            return _static_strings(idx, idx.files[tgt], v, depth + 1)
        if tgt:
            mod = _module(idx, tgt)
            e = mod.value(oname) if mod is not None else None
            e = _unwrap(e)
            if e is not None and e.type in ("object", "enum_declaration"):
                return _static_strings(idx, mod.sf, _object_pairs(mod.sf, e).get(pname), depth + 1) if e.type == "object" else \
                    ([m.group(1)] if (m := re.search(r"\b" + re.escape(pname) + r"\s*=\s*['\"]([^'\"]*)['\"]", mod.sf.node_text(e))) else None)
        return None
    return None


def _url_text(idx, sf, node, depth=0):
    """Best static text of a URL expression: literals and constants are substituted, `process.env.X` and
    other dynamic parts are kept as `${...}`. None when the expression names nothing static (a parameter)."""
    node = _unwrap(node)
    if node is None or depth > 9:
        return None
    t = node.type

    def part(e):
        v = _url_text(idx, sf, e, depth + 1)
        return v if v is not None else "${" + sf.node_text(e) + "}"
    if t == "string":
        return sf.node_text(node)[1:-1]
    if t == "template_string":
        out = ""
        for c in node.children:
            if c.type == "template_substitution":
                e = c.named_children[0] if c.named_children else None
                out += part(e) if e is not None else ""
            elif c.type != "`":
                out += sf.node_text(c)
        return out
    if t == "binary_expression" and sf.node_text(node.child_by_field_name("operator") or node).strip() == "+":
        return part(node.child_by_field_name("left")) + part(node.child_by_field_name("right"))
    if t == "binary_expression" and sf.node_text(node.child_by_field_name("operator") or node).strip() in ("||", "??"):
        # process.env.API_URL || 'http://localhost:8080/api': the default names the intended target
        left, right = _url_text(idx, sf, node.child_by_field_name("left"), depth + 1), _url_text(idx, sf, node.child_by_field_name("right"), depth + 1)
        # a loopback default (`|| 'http://localhost:4001'`) is the developer's local fallback, not the deployed
        # target: keep the env/variable text so compose resolution or the env host still applies
        rh = host_of_url(right)[0] if right is not None else None
        if rh and not is_local(rh) and (left is None or left.startswith("${")):
            return right
        mv = re.fullmatch(r"\$\{process\.env\.(\w+)\}", left or "")
        if rh and is_local(rh) and mv and _env_only_loopback(idx, mv.group(1), sf.path):
            return right                   # every value the repo's deployment files give the variable is loopback too
        return left if left is not None else right
    if t in ("identifier", "shorthand_property_identifier"):
        name = sf.node_text(node)
        found, v = _scope_decl(sf, name, node)
        if found:
            return _url_text(idx, sf, v, depth + 1) if v is not None and v.type not in FUNC_ALL else None
        f, v = _imported_value(idx, sf, name)
        return _url_text(idx, idx.files[f], v, depth + 1) if v is not None else None
    if t == "member_expression":
        txt = re.sub(r"\s+", "", sf.node_text(node))
        if txt.startswith("process.env."):
            return "${" + txt + "}"
        obj, prop = _unwrap(node.child_by_field_name("object")), node.child_by_field_name("property")
        if obj is not None and obj.type == "this" and prop is not None:
            fv = _this_field_value(sf, node, sf.node_text(prop))      # this.baseUrl = 'https://...' (class field)
            if fv is not None:
                return _url_text(idx, sf, fv, depth + 1)
        if obj is not None and prop is not None and sf.node_text(prop) == "href" and _is_url_object(sf, obj):
            return _url_text(idx, sf, obj, depth + 1)                # url.href: the URL's text
        v = _static_strings(idx, sf, node)
        return v[0] if v and len(v) == 1 else None
    if t == "new_expression" and re.sub(r"\s+", "", sf.node_text(node.child_by_field_name("constructor") or node)) in ("URL", "url.URL"):
        # WHATWG `new URL(input[, base])`: input alone, or input resolved against base
        a = _args(node.child_by_field_name("arguments"))
        if not a:
            return None
        if len(a) == 1:
            return _url_text(idx, sf, a[0], depth + 1)
        rel, base = _url_text(idx, sf, a[0], depth + 1), _url_text(idx, sf, a[1], depth + 1)
        if rel is not None and re.match(r"^[a-z][a-z0-9+.-]*://", rel, re.I):
            return rel
        if base is None:
            return None
        if rel is None or rel.startswith("${"):
            return None          # an input not known to be relative may be an absolute URL that replaces the base
        if rel.startswith("/"):
            m = re.match(r"^([a-z][a-z0-9+.-]*://[^/]*)", base, re.I)
            return (m.group(1) if m else base.rstrip("/")) + rel
        return base.rsplit("/", 1)[0] + "/" + rel if re.match(r"^[a-z][a-z0-9+.-]*://[^/]+/", base, re.I) else base.rstrip("/") + "/" + rel
    if t == "call_expression":
        fn = _unwrap(node.child_by_field_name("function"))
        a = _args(node.child_by_field_name("arguments"))
        if fn is not None and fn.type == "identifier" and sf.node_text(fn) == "String" and len(a) == 1:
            return _url_text(idx, sf, a[0], depth + 1)                # String(url)
        if fn is not None and fn.type == "member_expression" and not a and sf.node_text(fn.child_by_field_name("property") or fn) in ("toString", "toJSON") \
                and _is_url_object(sf, fn.child_by_field_name("object")):
            return _url_text(idx, sf, fn.child_by_field_name("object"), depth + 1)     # url.toString()
    return None


def _is_url_object(sf, node):
    """True when an expression is a WHATWG URL object: `new URL(...)`, or a const bound to one."""
    node = _unwrap(node)
    if node is None:
        return False
    if node.type == "new_expression":
        return re.sub(r"\s+", "", sf.node_text(node.child_by_field_name("constructor") or node)) in ("URL", "url.URL")
    if node.type == "identifier":
        found, v = _scope_decl(sf, sf.node_text(node), node)
        return found and v is not None and _unwrap(v) is not None and _unwrap(v).type == "new_expression" and _is_url_object(sf, v)
    return False


def _this_field_value(sf, node, name):
    """Initialiser of `this.<name>` in the class around `node`: a field declaration with a value
    (`private readonly baseUrl = '...'`), else the one constructor assignment `this.name = <expr>`, provided
    nothing else in the class assigns it."""
    cls = node.parent
    while cls is not None and cls.type not in ("class_declaration", "abstract_class_declaration", "class"):
        cls = cls.parent
    body = cls.child_by_field_name("body") if cls is not None else None
    if body is None:
        return None
    vals = []
    for c in body.named_children:
        if c.type in ("public_field_definition", "field_definition"):
            nm = c.child_by_field_name("name") or c.child_by_field_name("property")
            if nm is not None and sf.node_text(nm) == name and c.child_by_field_name("value") is not None:
                if re.match(r"^(?:[\w@]+\s+)*static\b", sf.node_text(c)):
                    return None
                vals.append(c.child_by_field_name("value"))
    for a in walk(body):
        if a.type in ("assignment_expression", "augmented_assignment_expression"):
            left = a.child_by_field_name("left")
            if left is not None and re.sub(r"\s+", "", sf.node_text(left)) == "this." + name:
                vals.append(a.child_by_field_name("right"))
    return vals[0] if len(vals) == 1 else None


_DEV_DESCRIPTOR_RX = re.compile(r"(?:^|[./_-])(dev|development|test|tests|testing|local|override|debug|ci|e2e|example|sample|template|dist|defaults?)(?:[./_-]|$)", re.I)


def _env_values_index(idx):
    """{NAME: [(scope directory, value)]} of the values the repository's deployment descriptors give environment
    variables, read once per repository: compose `environment` and build `args` (scoped to the service's build
    context; compose files named for development, testing or overrides are left out), Dockerfile ENV (not ARG
    defaults), `.env` / `.env.production` (not .env.example, .env.development, ...) scoped to their directory,
    and Kubernetes manifests (env name/value pairs, ConfigMap data through the workloads that reference it) scoped
    to the source directory of the workload; a workload that cannot be tied to one gives no value."""
    cached = idx.__dict__.get("_js_env_index")
    if cached is not None:
        return cached
    out = {}

    def add(name, scope, value):
        value = str(value).strip().strip("\"'")
        if name and value and not value.startswith("$"):
            out.setdefault(str(name), []).append((scope, value))

    def read(rel):
        try:
            with open(os.path.join(idx.root, rel), encoding="utf-8", errors="replace") as fh:
                return fh.read(400000)
        except OSError:
            return None
    kv_rx = re.compile(r"^[ \t-]*[\"']?([A-Za-z_]\w*)[\"']?\s*[:=]\s*[\"']?([^\s\"'#]+)", re.M)
    for rel in idx.config_files:
        fn = os.path.basename(rel)
        d = os.path.dirname(rel)
        if fn.startswith(("docker-compose", "compose.")) and fn.endswith((".yml", ".yaml")):
            stem = re.sub(r"^(docker-)?compose", "", fn)
            if _DEV_DESCRIPTOR_RX.search(stem):
                continue
            text = read(rel)
            if text is None:
                continue
            try:
                import yaml
                doc = yaml.safe_load(text) or {}
            except Exception:
                doc = None
            services = doc.get("services") if isinstance(doc, dict) else None
            if not isinstance(services, dict):
                for k, v in kv_rx.findall(text):          # unreadable: every assignment counts, repository-wide
                    add(k, "", v)
                continue
            for svc in services.values():
                if not isinstance(svc, dict) or svc.get("build") is None:
                    continue                               # an image-only service runs no code of this repository
                b = svc["build"]
                ctx = b if isinstance(b, str) else (b.get("context") or ".") if isinstance(b, dict) else "."
                scope = os.path.normpath(os.path.join(d, str(ctx))).replace(os.sep, "/")
                scope = "" if scope in (".", "") else scope
                env = svc.get("environment") or {}
                if isinstance(env, list):
                    env = dict((str(e).split("=", 1) + [""])[:2] for e in env)
                args = b.get("args") if isinstance(b, dict) else None
                if isinstance(args, list):
                    args = dict((str(e).split("=", 1) + [""])[:2] for e in args)
                for m in (env, args):
                    if isinstance(m, dict):
                        for k, v in m.items():
                            if v is not None:
                                add(k, scope, v)
        elif fn.startswith("Dockerfile") or fn.endswith(".Dockerfile"):
            if _DEV_DESCRIPTOR_RX.search(fn[len("Dockerfile"):] if fn.startswith("Dockerfile") else fn):
                continue
            text = read(rel) or ""
            for line in re.findall(r"^\s*ENV\s+(.+)$", text, re.M | re.I):
                if "=" in line:
                    for k, v in re.findall(r"([A-Za-z_]\w*)=(\"[^\"]*\"|'[^']*'|\S+)", line):
                        add(k, d, v)
                else:
                    kv = line.split(None, 1)
                    if len(kv) == 2:
                        add(kv[0], d, kv[1])
        elif fn.startswith(".env") and not _DEV_DESCRIPTOR_RX.search(fn[len(".env"):]):
            for k, v in re.findall(r"^\s*(?:export\s+)?([A-Za-z_]\w*)\s*=\s*[\"']?([^\s\"'#]+)", read(rel) or "", re.M):
                add(k, d, v)
    from ..index import IGNORE_DIRS
    yamls = []
    for dirpath, dirnames, filenames in os.walk(idx.root):      # ConfigMaps are not in k8s_files
        dirnames[:] = sorted(x for x in dirnames if x not in IGNORE_DIRS and not x.startswith("."))
        yamls += [os.path.relpath(os.path.join(dirpath, f), idx.root).replace(os.sep, "/") for f in sorted(filenames) if f.endswith((".yml", ".yaml"))]
    # Kubernetes: a value counts only for the source directory of the workload that receives it (found from the
    # workload's name, its containers' names and images); a ConfigMap's data for the workloads that reference it.
    # A workload that cannot be tied to a directory gives no value, so the variable is kept.
    pkg_dirs = {os.path.dirname(f) for f in idx.config_files if os.path.basename(f) == "package.json" and "node_modules/" not in f}

    def contexts(names, images):
        cands = []
        for nm in list(names) + [str(i).split("/")[-1].split(":")[0].split("@")[0] for i in images]:
            if nm:
                cands += [f"src/{nm}", nm, f"services/{nm}", f"apps/{nm}", f"packages/{nm}", f"cmd/{nm}"]
        found = sorted({c for c in cands if any(p.startswith(c + "/") for p in idx.files)})
        if not found and len(pkg_dirs) == 1 and next(iter(pkg_dirs)) == "":
            found = [""]                    # a repository with a single JavaScript project at its root
        return found
    cm_data, cm_users = {}, {}
    for rel in sorted(set(yamls) | set(idx.k8s_files)):
        fn = os.path.basename(rel)
        if fn.startswith(("docker-compose", "compose")) or _DEV_DESCRIPTOR_RX.search(rel):
            continue
        text = read(rel)
        if not text or not re.search(r"^kind:\s*\w+", text, re.M):
            continue
        try:
            import yaml
            docs = list(yaml.safe_load_all(text))
        except Exception:
            docs = []
        for doc in docs:
            if not isinstance(doc, dict):
                continue
            if doc.get("kind") == "ConfigMap" and isinstance(doc.get("data"), dict):
                nm = str((doc.get("metadata") or {}).get("name") or "")
                for k, v in doc["data"].items():
                    if isinstance(v, (str, int, float)):
                        cm_data.setdefault(nm, []).append((k, v))
                continue
            pod = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
            for k in ("jobTemplate", "template"):            # CronJob -> Job -> Pod template -> Pod spec
                if isinstance(pod.get(k), dict):
                    pod = pod[k].get("spec") if isinstance(pod[k].get("spec"), dict) else {}
            ctrs = [c for c in (pod.get("containers") or []) + (pod.get("initContainers") or []) if isinstance(c, dict)]
            if not ctrs:
                continue
            wname = str((doc.get("metadata") or {}).get("name") or "")
            for c in ctrs:
                scopes = contexts([wname, str(c.get("name") or "")], [c.get("image") or ""])
                for e in c.get("env") or []:
                    if not isinstance(e, dict):
                        continue
                    ref = ((e.get("valueFrom") or {}).get("configMapKeyRef") or {}) if isinstance(e.get("valueFrom"), dict) else {}
                    if ref.get("name"):
                        cm_users.setdefault(str(ref["name"]), []).append((scopes, str(ref.get("key") or ""), str(e.get("name") or "")))
                    elif e.get("name") and e.get("value") is not None:
                        for sc in scopes:
                            add(e["name"], sc, e["value"])
                for ef in c.get("envFrom") or []:
                    ref = (ef.get("configMapRef") or {}) if isinstance(ef, dict) else {}
                    if ref.get("name"):
                        cm_users.setdefault(str(ref["name"]), []).append((scopes, None, str(ef.get("prefix") or "")))
    for nm, uses in cm_users.items():
        for scopes, key, alias in uses:
            for k, v in cm_data.get(nm, ()):
                if key is None:
                    for sc in scopes:
                        add(alias + str(k), sc, v)
                elif str(k) == key:
                    for sc in scopes:
                        add(alias, sc, v)
    idx.__dict__["_js_env_index"] = out
    return out


def _env_only_loopback(idx, var, path=""):
    """True when the deployment descriptors of the service that holds `path` (see _env_values_index) assign `var`
    at least once and only ever a loopback URL or host. Developer defaults (.env.example, a dev compose file, a
    Dockerfile ARG) do not count: without a deployed value the variable is kept."""
    cache = idx.__dict__.setdefault("_js_env_values", {})
    key = (var, path)
    if key not in cache:
        vals = [v for scope, v in _env_values_index(idx).get(var, ()) if not scope or path == scope or path.startswith(scope.rstrip("/") + "/")]
        cache[key] = bool(vals) and all(is_local(host_of_url(v)[0] or v.split(":")[0]) for v in vals)
    return cache[key]


def _client_factory(sf, v):
    """`axios.create({...})`, `got.extend({...})`, `ky.create(...)`, `require('axios').create(...)` -> (package, options node)."""
    v = _unwrap(v)
    if v is None or v.type != "call_expression":
        return None
    f = v.child_by_field_name("function")
    if f is None or f.type != "member_expression" or sf.node_text(f.child_by_field_name("property")) not in ("create", "extend"):
        return None
    o = _unwrap(f.child_by_field_name("object"))
    pkg = None
    if o is not None and o.type == "identifier":
        pkg = sf.bindings.get(sf.node_text(o))
        pkg = pkg if pkg in HTTP_CLIENT_PKGS else ("axios" if sf.node_text(o) == "axios" and pkg is None else None)
    elif o is not None and _is_require(o):
        a = _args(o.child_by_field_name("arguments"))
        pkg = _str(sf, a[0]) if a else None
        pkg = pkg if pkg in HTTP_CLIENT_PKGS else None
    if not pkg:
        return None
    a = _args(v.child_by_field_name("arguments"))
    return pkg, (a[0] if a and a[0].type == "object" else None)


def _base_of(idx, sf, text):
    """(host, scheme) of a client base URL text: a literal host, env:NAME, or variable:...; None for a
    relative base ('/api'), which keeps calls same-origin."""
    if text is None:
        return None
    t = text.strip()
    if t.startswith(("/", ".")) or not t:
        return None
    h, sch = host_of_url(t)
    if h:
        return h, sch
    env = _env_host(t)
    return (env, None) if env else ("variable:" + t[:30], None)


def _client_options_base(idx, sf, opts):
    if opts is None:
        return None
    e = _obj_entries(sf, opts)
    for k in ("baseURL", "prefixUrl", "baseUrl"):
        if k in e:
            return _base_of(idx, sf, _url_text(idx, sf, e[k]))
    return None


def _returned_function(sf, fn):
    """The function a factory returns: `() => (req, res) => ...`, `function f() { return async (req, res) => ... }`."""
    body = fn.child_by_field_name("body")
    if body is None:
        return None
    if body.type != "statement_block":
        cands = [body]
    else:
        cands = []
        for r in walk(body):
            if r.type == "return_statement" and r.named_children:
                q = r.parent
                while q is not None and q.type not in FUNC_ALL:
                    q = q.parent
                if _same(q, fn):
                    cands.append(r.named_children[0])
    for c in cands:
        c = _unwrap(c); hops = 0
        while c is not None and c.type == "call_expression" and hops < 4:    # return asyncHandler(async (req, res) => ...)
            c = next((_unwrap(x) for x in _args(c.child_by_field_name("arguments")) if _unwrap(x) is not None and _unwrap(x).type in FUNC_NODES), None); hops += 1
        if c is not None and c.type in FUNC_NODES:
            return c
    return None


def _never_blocks(sf, fn):
    """A (req, res, next) middleware that can never reject a request: it never touches the response, never
    throws, passes no error to next(), and every await or verify call is inside a try block."""
    ps = _params(sf, fn)
    if len(ps) < 3 or not ps[1] or not ps[2]:
        return False
    res, nxt = ps[1], ps[2]
    body = fn.child_by_field_name("body")
    if body is None:
        return False
    for c in walk(body):
        if c.type == "throw_statement":
            return False
        if c.type == "identifier":
            t = sf.node_text(c)
            if t == res:
                return False
            if t == nxt:
                p = c.parent
                if not (p is not None and p.type == "call_expression" and _same(p.child_by_field_name("function"), c) and not _args(p.child_by_field_name("arguments"))):
                    return False
        risky = c.type == "await_expression" or (c.type == "call_expression" and re.search(r"(verify|authenticat|decode|introspect)", sf.node_text(c.child_by_field_name("function") or c)[:80], re.I))
        if risky:
            q, child, guarded = c.parent, c, False
            while q is not None and not _same(q, fn):
                if q.type == "try_statement" and _same(q.child_by_field_name("body"), child):
                    guarded = True; break
                child, q = q, q.parent
            if not guarded:
                return False
    return True


_PROVIDERS = [(r"github", "GitHub"), (r"google", "Google"), (r"facebook", "Facebook"), (r"linkedin", "LinkedIn"), (r"discord", "Discord"),
              (r"microsoft|azure|login\.microsoftonline", "Microsoft"), (r"steam", "Steam"), (r"twitter|(^|\.)x\.com", "X (Twitter)"), (r"twitch", "Twitch"),
              (r"instagram", "Instagram"), (r"tumblr", "Tumblr"), (r"intuit|quickbooks", "Intuit"), (r"apple", "Apple"), (r"gitlab", "GitLab"), (r"auth0", "Auth0"), (r"okta", "Okta")]


def _provider_name(pkg, hosts=()):
    """Display name of the identity provider behind a passport strategy package or its OAuth hosts."""
    for text in list(hosts) + [pkg or ""]:
        for rx, name in _PROVIDERS:
            if re.search(rx, text or "", re.I):
                return name
    m = IDP_RX.match(pkg or "")
    return m.group("p").replace("-", " ").title() if m else (hosts[0] if hosts else "identity provider")


def _strategy_name(pkg):
    """Default strategy name a passport package registers: passport-github2 -> github, passport-google-oauth20 -> google."""
    m = IDP_RX.match(pkg or "")
    if not m or m.group("p") in ("oauth2", "oauth", "oauth1", "custom"):
        return None
    p = re.sub(r"-?(oauth2?0?|openid(connect)?)$", "", m.group("p"))
    p = re.sub(r"\d+$", "", p)
    return {"http-bearer": "bearer", "local": "local", "jwt": "jwt"}.get(p, p) or None


def _module_local_name(spec):
    """'./middleware/is-auth' -> 'isAuth' (an index module takes its directory's name)."""
    parts = [p for p in re.split(r"[/\\]", spec or "") if p and p not in (".", "..")]
    if parts and re.match(r"^index(\.\w+)?$", parts[-1]):
        parts = parts[:-1]
    base = re.sub(r"\.(js|ts|mjs|cjs|jsx|tsx)$", "", parts[-1]) if parts else ""
    return re.sub(r"[-_.](\w)", lambda m: m.group(1).upper(), base)


def _obj_entries(sf, obj):
    """key -> value node for an object literal: pairs, `{ handler }` shorthand and `handler() {}` methods."""
    out = {}
    for pr in obj.named_children:
        if pr.type == "pair":
            out[sf.node_text(pr.child_by_field_name("key")).strip("'\"")] = pr.child_by_field_name("value")
        elif pr.type == "shorthand_property_identifier":
            out[sf.node_text(pr)] = pr
        elif pr.type == "method_definition" and pr.child_by_field_name("name") is not None:
            out[sf.node_text(pr.child_by_field_name("name"))] = pr
    return out


def _plugin_param(sf):
    """First parameter of the function a plugin module exports."""
    mod = _Module(sf)
    v = _unwrap(mod.value("default"))
    if v is not None and v.type == "call_expression":           # fp(async (fastify) => ...)
        a = _args(v.child_by_field_name("arguments"))
        v = _unwrap(a[0]) if a else None
        if v is not None and v.type == "identifier":
            v = _unwrap(mod.decls.get(sf.node_text(v)))
    if v is not None and v.type in FUNC_ALL:
        ps = _params(sf, v)
        return ps[0] if ps and ps[0] else None
    return None


URLISH_ENV = re.compile(r"(URL|URI|HOST|ADDR|ADDRESS|ENDPOINT|BASE|SERVER|API_ROOT|DOMAIN)", re.I)


def _env_host(text):
    """The environment variable that supplies the host of a URL expression, if any: the variable in
    host position (`${process.env.API_URL}/x`, process.env.API_URL + '/x'), or one named like a URL.
    An API key interpolated into a query string is not a host."""
    m = re.match(r"^\s*[`'\"]?\s*(?:\$\{\s*)?process\.env\.([A-Za-z0-9_]+)", text)
    if m:
        return "env:" + m.group(1)
    for name in re.findall(r"process\.env\.([A-Za-z0-9_]+)", text):
        if URLISH_ENV.search(name):
            return "env:" + name
    return None


def _repo_has_server(idx):
    if not hasattr(idx, "_js_server_dep"):
        idx._js_server_dep = False
        for f in idx.config_files:
            if f.endswith("package.json"):
                try:
                    with open(os.path.join(idx.root, f), encoding="utf-8", errors="replace") as fh:
                        deps = json.load(fh)
                except Exception:  # noqa: BLE001
                    continue
                if isinstance(deps, dict) and any(isinstance(deps.get(k), dict) and any(p in SERVER_PKGS for p in deps[k]) for k in ("dependencies", "devDependencies")):
                    idx._js_server_dep = True
                    break
    return idx._js_server_dep


class _JsFile:
    def __init__(self, idx, sf, facts):
        self.idx, self.sf, self.facts = idx, sf, facts
        b = sf.bindings
        self.store_locals = {nm: STORE_PKGS[spec] for nm, spec in b.items() if spec in STORE_PKGS}
        self.client_locals = {nm for nm, spec in b.items() if spec in HTTP_CLIENT_PKGS}
        self.sdk_locals = {nm: spec for nm, spec in b.items() if SDK_PKGS.get(spec)}
        self.offline_sdk, self.sdk_import_fact = {}, {}
        self.grpc_locals = {nm for nm, spec in b.items() if spec in GRPC_PKGS}
        self.model_locals = {}      # local -> (logical name, technology)
        self.store_pkg = {nm: spec for nm, spec in b.items() if spec in STORE_PKGS}
        self.knex_queries = set()
        self.code_locals, self.code_classes = set(), {}     # imports that are project code; imported project classes -> (file, class)
        self._chains_done = set()
        self.instance_locals = {}   # local -> (logical name, technology) for model instances (doc.save())
        self.app_locals, self.router_locals = set(), set()
        self.has_server = any(spec in SERVER_PKGS for spec in b.values())
        if not self.has_server and _repo_has_server(idx) and re.search(r"(?:async\s+)?(?:function\s*\w*\s*)?\(\s*(fastify|app|router|server|instance)\b[^)]*\)\s*(?:=>|\{)", sf.text):
            self.has_server = True        # a plugin or route module that receives the server instance as a parameter
        self.base_url_of, self.client_pkg = {}, {}     # client local -> (host, scheme) of its base URL; -> package
        self._plugin_fns = {}       # (start, end) of a same-file plugin function -> (parameter, router key)
        self.calls = [n for n in walk(sf.tree.root_node) if n.type == "call_expression"]
        self.declarators = [n for n in walk(sf.tree.root_node) if n.type == "variable_declarator"]

    def ev(self, node_or_line, end=None):
        if isinstance(node_or_line, int):
            return evidence(self.sf, node_or_line, end or node_or_line, DET)
        return evidence(self.sf, self.sf.line(node_or_line), end or self.sf.line(node_or_line), DET)

    def resolve_local(self, name):
        root = name.split(".")[0]
        return self.idx.resolve(self.sf, self.sf.bindings[root]) if root in self.sf.bindings else None

    # ------------------------------------------------------------------ driver
    def run(self):
        self._imports()
        for local, spec in sorted(self.sf.bindings.items()):
            if spec in ("knex", "sequelize", "objection") and self.store_locals.get(local) == "sql":
                self.store_locals[local] = self._sql_engine()
        self._cross_file_locals()
        stores, _consts = self._decorations()
        for name, tech in stores.items():     # const { elastic } = fastify: a client another plugin decorated the instance with
            if name not in self.store_locals and re.search(r"\{[^{}]*\b" + re.escape(name) + r"\b[^{}]*\}\s*=\s*\w+\s*(?:$|[;\n])", self.sf.text, re.M):
                self.store_locals[name] = tech
        self._cross_file_clients()
        self._models()
        self._inline_validation()
        self._aliases(); self._aliases()
        self._env_and_clients()
        self._routers()
        self._plugin_scopes()
        self._real_routers = set(self.app_locals | self.router_locals)
        self._nextjs_routes()
        self._request_fields()
        self._secrets_and_literals()
        for n in self.calls:
            fn = n.child_by_field_name("function"); args = n.child_by_field_name("arguments")
            if fn is None or args is None:
                continue
            ftxt = _txt(self.sf, fn)
            root, members = _callee_parts(ftxt)
            nargs = _args(args)
            self._schemas(n, ftxt, nargs)
            self._routes(n, fn, ftxt, root, members, nargs)
            self._stores(n, fn, ftxt, root, members, nargs)
            self._outbound(n, ftxt, root, members, nargs)
            if ftxt in ("NextAuth", "getServerSession") and nargs and nargs[-1].type == "identifier" and str(self.sf.bindings.get(ftxt, "")).startswith("next-auth"):
                self._next_auth(n, ftxt, self.sf.node_text(nargs[-1]))
            if len(members) == 1 and root in ("fastify", "app", "server", "instance", "this") and members[0] in self._decorated_fns():
                for tf, tn in self._decorated_fns()[members[0]]:          # fastify.isUserAllowed(...): a decorated function
                    self.facts.add("call_edge", DET, self.ev(n), file=self.sf.path, line=self.sf.line(n), target_file=tf, target_symbol=tn)
        self.mount_tables_and_calls()
        self.grpc_clients()
        self._consumers()
        self._passport_strategies()
        self._offline_only_sdks()

    def _offline_only_sdks(self):
        """An SDK client this file uses only through offline operations (OFFLINE_SDK_OPS: building an authorization
        URL, setting credentials) sends nothing to the provider: its import is marked `offline_only` so it does not
        stand in for an unresolved call. Any other use of the client (another method, passing it on) keeps it."""
        sf = self.sf
        for pkg, accs in self.offline_sdk.items():
            fid = self.sdk_import_fact.get(pkg)
            if fid is None:
                continue
            ok = True
            for acc in accs:
                for m in re.finditer(r"(?<![\w.$])" + re.escape(acc).replace(r"\.", r"\s*\.\s*") + r"(?![\w$])(\s*\.\s*(\w+))?(\s*=(?!=))?", sf.text):
                    line = sf.text[:m.start()].count("\n") + 1
                    if re.match(r"^\s*import\b", sf.lines[line - 1] if line - 1 < len(sf.lines) else ""):
                        continue
                    if m.group(3) or (m.group(2) and m.group(2) in OFFLINE_SDK_OPS[pkg]):
                        continue
                    ok = False
                    break
                if not ok:
                    break
            if ok and not any(f.get("package") == pkg and f["file"] == sf.path and f.get("operation") != "sdk_import" for f in self.facts.by_kind("outbound_call")):
                self.facts.get(fid)["offline_only"] = True

    # ------------------------------------------------------------------ imports and locals
    def _imports(self):
        sf, facts = self.sf, self.facts
        for spec, line, names in sf.imports:
            if spec in STORE_PKGS:
                facts.add("store_access", DET, self.ev(line), file=sf.path, technology=STORE_PKGS[spec], operation="client_init", package=spec)
            if SDK_PKGS.get(spec):
                name, host, kind = SDK_PKGS[spec]
                fid = facts.add("outbound_call", DET, self.ev(line), file=sf.path, protocol="smtp" if "SMTP" in name else "https", operation="sdk_import", sdk_service=name, host=host, entity_kind=kind, package=spec)
                self.sdk_import_fact.setdefault(spec, fid)
            m = IDP_RX.match(spec)
            if m and m.group("p") not in ("local", "jwt", "http", "http-bearer", "anonymous", "custom", "oauth2", "oauth", "oauth1", "oauth2-refresh"):
                facts.add("outbound_call", DET, self.ev(line), file=sf.path, protocol="https", operation="sdk_import", sdk_service=f"{_provider_name(spec)} identity provider", host=None, entity_kind="system", package=spec)

    def _cross_file_locals(self):
        """A local imported from a project file that itself wraps a store or SDK package."""
        idx, sf = self.idx, self.sf
        for local, spec in sorted(sf.bindings.items()):
            tgt = idx.resolve(sf, spec)
            if not tgt or tgt == sf.path:
                continue
            tf = idx.files[tgt]
            techs = {STORE_PKGS[v] for v in tf.bindings.values() if v in STORE_PKGS}
            if not techs:   # one more hop: models/index.js -> ./user.model.js -> mongoose
                for v in tf.bindings.values():
                    t2 = idx.resolve(tf, v)
                    if t2:
                        techs |= {STORE_PKGS[x] for x in idx.files[t2].bindings.values() if x in STORE_PKGS}
            techs = sorted(techs - {"unknown"}) or sorted(techs)
            pkgs = {v for v in tf.bindings.values() if v in STORE_PKGS}
            if "knex" in pkgs:
                self.store_pkg.setdefault(local, "knex")
            if techs == ["sql"] and pkgs & {"knex", "sequelize", "objection"}:
                techs = [self._sql_engine(tgt)]
            hint = local.lower()
            f, v = _imported_value(idx, sf, local)
            code = _is_code_value(idx, idx.files[f], v) if v is not None else None
            if code:
                self.code_locals.add(local)
                u = _unwrap(v)
                if u is not None and u.type in ("class_declaration", "class", "abstract_class_declaration") and u.child_by_field_name("name") is not None:
                    self.code_classes[local] = (f, idx.files[f].node_text(u.child_by_field_name("name")))
            if techs and local not in self.store_locals:
                rules = [("redis", ("redis", "cache")), ("postgres", ("pool", "db", "sql", "pg", "knex")), ("mysql", ("pool", "db", "sql", "knex")), ("sqlite", ("db", "sql")), ("mssql", ("pool", "db", "sql")),
                         ("mongodb", ("mongo", "db")), ("kafka", ("kafka",)), ("rabbitmq", ("amqp", "rabbit", "channel")), ("s3", ("s3", "bucket"))]
                pick = next((t for t, keys in rules if t in techs and (any(k in hint for k in keys) or (t == "mongodb" and local[:1].isupper()))), None)
                if pick or len(techs) == 1:
                    self.store_locals[local] = pick or techs[0]
            sdks = sorted(v for v in set(tf.bindings.values()) if SDK_PKGS.get(v))
            if sdks and local not in self.sdk_locals and not code and (local[:1].isupper() or (not techs and any(hint.startswith(k) for k in ("stripe", "twilio", "mailer", "openai", "anthropic", "sendgrid", "slack", "s3", "ses", "sns")))):
                self.sdk_locals[local] = sdks[0]

    def _sql_engine(self, path=None):
        """The SQL engine behind knex / Sequelize: the client or dialect option in that file (or a module it
        imports), else the single driver the dependency manifests declare, else generic 'sql'."""
        idx = self.idx
        path = path or self.sf.path
        e = _file_engine(idx, path)
        if not e and path in idx.files:
            tf = idx.files[path]
            hits = {_file_engine(idx, t) for t in (idx.resolve(tf, v) for v in sorted(set(tf.bindings.values()))) if t} - {None}
            e = sorted(hits)[0] if len(hits) == 1 else None
        if not e:
            if not hasattr(idx, "_js_manifest_engine"):
                idx._js_manifest_engine = manifest_engine(idx)
            e = idx._js_manifest_engine
        return e or "sql"

    def _models(self):
        sf, idx = self.sf, self.idx
        mongoose_here = "mongoose" in sf.bindings.values() or _odm_of(idx, sf) == "mongodb"   # db.model() on an imported mongoose connection
        for n in self.calls:
            fn = n.child_by_field_name("function"); args = n.child_by_field_name("arguments")
            if fn is None or args is None or not args.named_child_count:
                continue
            ftxt = _txt(sf, fn)
            a = _args(args)
            m_init = re.match(r"^(\w+)\.init$", ftxt)
            if m_init and len(a) >= 2 and a[1].type == "object" and re.search(r"\bclass\s+" + m_init.group(1) + r"\s+extends\s+(\w+\.)?Model\b", sf.text):
                opts = _obj_entries(sf, a[1])               # class X extends Model {}; X.init(attrs, { sequelize, tableName })
                name = (_str(sf, opts["tableName"]) if "tableName" in opts else None) or (_str(sf, opts["modelName"]) if "modelName" in opts else None) or m_init.group(1)
                self.model_locals[m_init.group(1)] = (name, self._sql_engine())
                self.facts.add("store_access", DET, self.ev(n), file=sf.path, technology=self._sql_engine(), operation="model_definition", logical_name=name)
                continue
            if ftxt not in ("mongoose.model", "dynamoose.model", "model", "sequelize.define", "db.define", "db.model", "connection.model"):
                continue
            name = _str(sf, args.named_children[0])
            if not name:
                continue
            tech = "mongodb" if (mongoose_here or ftxt.startswith("mongoose")) and "define" not in ftxt else "sql"
            if ftxt.startswith("dynamoose") or (ftxt == "model" and "dynamoose" in sf.bindings.values()):
                tech = "dynamodb"
            if "define" in ftxt:
                opts = _obj_entries(sf, a[2]) if len(a) >= 3 and a[2].type == "object" else {}
                name = (_str(sf, opts["tableName"]) if "tableName" in opts else None) or name
                tech = self._sql_engine()
            p = n.parent
            while p is not None and p.type in ("member_expression", "call_expression", "parenthesized_expression"):
                p = p.parent
            if p is not None and p.type == "variable_declarator" and p.child_by_field_name("name") is not None:
                self.model_locals[sf.node_text(p.child_by_field_name("name"))] = (name, tech)
            self.facts.add("store_access", DET, self.ev(n), file=sf.path, technology=tech, operation="model_definition", logical_name=name)
        # models imported from other files: the model's declared name when resolvable, else the local name
        for local, spec in sorted(sf.bindings.items()):
            if local in self.model_locals or not local[:1].isupper():
                continue
            tgt = self._follow_reexport(idx.resolve(sf, spec), local)
            if not tgt or not re.search(r"model", spec + tgt, re.I):
                continue
            ttext = idx.files[tgt].text
            m = re.search(r"(?:mongoose\.)?model\(\s*['\"](\w+)['\"]", ttext)
            uses_mongoose = "mongoose" in ttext
            uses_dynamoose = "dynamoose" in idx.files[tgt].bindings.values()
            agg = self._aggregated_model(tgt, local)
            if agg:
                self.model_locals[local] = agg
            elif m or uses_mongoose or "sequelize" in ttext.lower():
                self.model_locals[local] = (m.group(1) if m and len(re.findall(r"\bmodel\(\s*['\"]", ttext)) == 1 else local,
                                            "mongodb" if uses_mongoose else ("dynamodb" if uses_dynamoose else self._sql_engine(tgt)))
        # const User = db.user, where db is a models/index.js aggregator: db.user = require('./user.model')(sequelize, Sequelize)
        for d in self.declarators:
            nm, v = d.child_by_field_name("name"), _unwrap(d.child_by_field_name("value"))
            if nm is None or v is None or nm.type != "identifier" or v.type != "member_expression" or sf.node_text(nm) in self.model_locals:
                continue
            obj, prop = v.child_by_field_name("object"), v.child_by_field_name("property")
            if obj is not None and obj.type == "identifier" and prop is not None and sf.node_text(obj) in sf.bindings:
                tgt = idx.resolve(sf, sf.bindings[sf.node_text(obj)])
                agg = self._aggregated_model(tgt, sf.node_text(prop)) if tgt else None
                if agg:
                    self.model_locals[sf.node_text(nm)] = agg
        if "@prisma/client" in sf.bindings.values():
            for local, spec in sf.bindings.items():
                if spec == "@prisma/client":
                    self.store_locals.setdefault(local, "sql")

    def _aggregated_model(self, tgt, member):
        """models/index.js: db.<member> = require('./x.model')(sequelize, DataTypes) -> the model x.model defines."""
        idx = self.idx
        tsf = idx.files.get(tgt)
        if tsf is None:
            return None
        m = re.search(r"\b\w+\.(?:" + re.escape(member) + r")\s*=\s*require\(\s*['\"]([^'\"]+)['\"]\s*\)\s*\(", tsf.text) or \
            re.search(r"\b\w+\[\s*['\"]" + re.escape(member) + r"['\"]\s*\]\s*=\s*require\(\s*['\"]([^'\"]+)['\"]\s*\)\s*\(", tsf.text)
        mf = idx.resolve(tsf, m.group(1)) if m else None
        if not mf:
            return None
        mt = idx.files[mf].text
        dm = re.search(r"\.define\(\s*['\"](\w+)['\"]", mt)
        if not dm:
            return None
        tm = re.search(r"tableName\s*:\s*['\"](\w+)['\"]", mt)
        return ((tm or dm).group(1), self._sql_engine(tgt))

    def _inline_validation(self):
        """Schema.parse(req.body), schema.validate(req.query), validationResult(req) inside a handler:
        input validation that runs in the handler rather than as middleware."""
        sf = self.sf
        for n in self.calls:
            fn = n.child_by_field_name("function"); args = n.child_by_field_name("arguments")
            if fn is None or args is None:
                continue
            ftxt = _txt(sf, fn)
            atxt = sf.node_text(args)
            on_request = re.search(r"\b(req|request|ctx\.request)\.(body|query|params|headers)\b", atxt)
            m = re.match(r"^([\w.]+)\.(parse|safeParse|parseAsync|safeParseAsync|validate|validateAsync|validateSync|assert)$", ftxt)
            if (m and on_request) or (ftxt in ("validationResult", "matchedData") and re.match(r"^\(\s*req\s*\)", atxt)):
                name = ftxt if len(ftxt) <= 60 else ftxt[-60:]
                self.facts.add("control", DET, self.ev(n), file=sf.path, control_kind="input_validation", name=name, scope="handler", handler_file=sf.path)

    def _follow_reexport(self, tgt, name, depth=0):
        """models/index.js: module.exports.User = require('./user.model'), export { default as User } from './user.model',
        or const User = require('./user.model'); module.exports = { User }. Returns the defining file."""
        idx = self.idx
        if not tgt or depth > 3 or tgt not in idx.files:
            return tgt
        tsf = idx.files[tgt]
        t = tsf.text
        n = re.escape(name)
        m = (re.search(r"(?:module\.)?exports\." + n + r"\s*=\s*require\(\s*['\"]([^'\"]+)['\"]", t)
             or re.search(r"export\s*\{[^}]*\b(?:default\s+as\s+)?" + n + r"\b[^}]*\}\s*from\s*['\"]([^'\"]+)['\"]", t))
        if m:
            nxt = idx.resolve(tsf, m.group(1))
            return self._follow_reexport(nxt, name, depth + 1) if nxt and nxt != tgt else tgt
        if name in tsf.bindings and re.search(r"(module\.exports\s*=\s*\{[^}]*\b" + n + r"\b|export\s*\{[^}]*\b" + n + r"\b)", t):
            nxt = idx.resolve(tsf, tsf.bindings[name])
            return self._follow_reexport(nxt, name, depth + 1) if nxt and nxt != tgt else tgt
        return tgt

    def _aliases(self):
        """const pool = new Pool(); const doc = await Model.findOne(); const Tutorial = db.tutorials"""
        sf = self.sf
        for n in self.declarators:
            nm = n.child_by_field_name("name"); v = n.child_by_field_name("value")
            if nm is None or v is None or nm.type != "identifier":
                continue
            while v is not None and v.type in ("await_expression", "parenthesized_expression", "as_expression", "non_null_expression"):
                v = v.named_children[0] if v.named_children else None
            if v is None:
                continue
            local = sf.node_text(nm)
            root = None
            if v.type == "new_expression":
                c = v.child_by_field_name("constructor"); root = sf.node_text(c).split(".")[0] if c is not None else None
            elif v.type == "call_expression":
                f = v.child_by_field_name("function")
                ft = _txt(sf, f)
                root = ft.split(".")[0].split("(")[0].strip() if f is not None else None
                last = ft.split("(")[0].split(".")[-1]
                if root in self.model_locals and local not in self.model_locals and (last in READ_OPS or last in ("create",)):
                    self.instance_locals[local] = self.model_locals[root]     # const doc = await Model.findOne(...)
                    continue
                if last in READ_OPS or last in WRITE_OPS or last in ("get", "post", "put", "patch", "delete", "request", "fetch", "json", "then") or ft == "fetch":
                    continue      # a query or response result is not a client
                if root in self.code_locals and "." in ft:
                    continue      # the result of a call into a project module (userService.getUserById()) is a value, not a client
                if "createQueryBuilder" in ft or root in ("getRepository", "getManager", "getConnection", "getMongoRepository") or last in REPO_FACTORIES:
                    continue      # a TypeORM repository or query builder: recorded with its entity
            elif v.type == "member_expression":
                root = sf.node_text(v).split(".")[0]
                if root in self.store_locals and self.store_locals[root] == "mongodb" and local not in self.model_locals and root not in self.model_locals and local[:1].isupper():
                    self.model_locals[local] = (sf.node_text(v).split(".")[-1], self.store_locals[root])
                else:
                    continue
            if not root or root == local:
                continue
            if root in self.model_locals and v.type == "new_expression" and local not in self.model_locals:
                self.instance_locals[local] = self.model_locals[root]         # const todo = new Todo(...)
                continue
            if v.type == "new_expression" and root in self.code_classes:
                continue          # an instance of a project class (a controller or service) is not a store client
            if root in self.store_locals and local not in self.store_locals:
                self.store_locals[local] = self.store_locals[root]
                if self.store_pkg.get(root) == "knex" and v.type == "call_expression":
                    self.store_pkg[local] = "knex"          # let q = db("articles").select(..); q = q.leftJoin("followers", ..)
                    self.knex_queries.add(local)
            elif root in self.sdk_locals and local not in self.sdk_locals:
                self.sdk_locals[local] = self.sdk_locals[root]
            elif root in self.client_locals:
                self.client_locals.add(local)
            elif root in self.grpc_locals:
                self.grpc_locals.add(local)

    def _env_and_clients(self):
        """HTTP client instances built in this file (axios.create, got.extend, ky.create) and their base URL."""
        sf = self.sf
        for n in self.declarators:
            nm = n.child_by_field_name("name"); v = n.child_by_field_name("value")
            if nm is None or v is None or nm.type != "identifier":
                continue
            uv = _unwrap(v)
            if uv is not None and uv.type == "new_expression" and uv.child_by_field_name("constructor") is not None \
                    and sf.bindings.get(sf.node_text(uv.child_by_field_name("constructor")).split(".")[0]) == "undici":
                ua = _args(uv.child_by_field_name("arguments"))       # new Client('https://api.example.com')
                host, scheme = host_of_url(_str(sf, ua[0]) or "") if ua and ua[0].type in ("string", "template_string") else (None, None)
                local = sf.node_text(nm)
                self.client_locals.add(local)
                self.client_pkg[local] = "undici"
                if host:
                    self.base_url_of[local] = (host, scheme)
                continue
            hit = _client_factory(sf, v)
            if hit:
                local = sf.node_text(nm)
                self.client_locals.add(local)
                self.client_pkg[local] = hit[0]
                base = _client_options_base(self.idx, sf, hit[1])
                if base:
                    self.base_url_of[local] = base
        for n in walk(sf.tree.root_node):          # axios.defaults.baseURL = '...'
            if n.type == "assignment_expression":
                left = re.sub(r"\s+", "", sf.node_text(n.child_by_field_name("left")))
                m = re.match(r"^(\w+)\.defaults\.baseURL$", left)
                if m and m.group(1) in self.client_locals:
                    base = _base_of(self.idx, sf, _url_text(self.idx, sf, n.child_by_field_name("right")))
                    if base:
                        self.base_url_of[m.group(1)] = base

    def _cross_file_clients(self):
        """An HTTP client instance exported by a project module (module.exports = axios.create(...), export
        default, export const, barrels) is a client in the importing file, with the module's base URL."""
        idx, sf = self.idx, self.sf
        for local, spec in sorted(sf.bindings.items()):
            if local in self.client_locals or not idx.resolve(sf, spec):
                continue
            f, v = _imported_value(idx, sf, local)
            if v is None or f is None:
                continue
            tsf = idx.files[f]
            hit = _client_factory(tsf, v)
            if hit:
                self.client_locals.add(local)
                self.client_pkg[local] = hit[0]
                base = _client_options_base(idx, tsf, hit[1])
                if base:
                    self.base_url_of[local] = base

    # ------------------------------------------------------------------ routers
    def _chain_owner(self, node, root):
        """The router object a call chain belongs to: the declared variable for `const x = Router().use(...)`,
        '__default__' for an exported anonymous chain, else the callee root."""
        if root not in ("Router", "express") and not root.startswith("require"):
            return root
        p = node.parent
        while p is not None and p.type in ("call_expression", "member_expression", "parenthesized_expression"):
            p = p.parent
        if p is not None and p.type == "variable_declarator" and p.child_by_field_name("name") is not None:
            return self.sf.node_text(p.child_by_field_name("name"))
        if p is not None and (p.type == "export_statement" or (p.type == "assignment_expression" and self.sf.node_text(p.child_by_field_name("left")).startswith("module.exports"))):
            return "__default__"
        return root

    NEXT_PAGES_RX = re.compile(r"(?:^|/)pages/(api/.*)\.(?:js|jsx|ts|tsx|mjs)$")
    NEXT_APP_RX = re.compile(r"(?:^|/)app/(?:(.*)/)?route\.(?:js|jsx|ts|tsx|mjs)$")
    NEXT_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
    NEXT_SESSION_CALLS = ("getServerSession", "unstable_getServerSession", "getToken", "getSession", "getAuth", "currentUser", "getIronSession", "getKindeServerSession", "getUser", "validateRequest")

    @staticmethod
    def _next_path(rel):
        segs = []
        for seg in rel.split("/"):
            if not seg or (seg.startswith("(") and seg.endswith(")")) or seg.startswith("@"):
                continue                                    # route groups and parallel-route slots are not URL segments
            m = re.fullmatch(r"\[{1,2}(?:\.\.\.)?(\w+)\]{1,2}", seg)
            segs.append("{" + m.group(1) + "}" if m else seg)
        if segs and segs[-1] == "index":
            segs.pop()
        return "/" + "/".join(segs)

    def _nextjs_routes(self):
        """Next.js file-system routing: pages/api/** default exports and app/**/route.* method exports
        (declarations, export clauses, destructured exports), wrapper calls as controls, and session checks
        that reject the request inside a handler as authentication."""
        sf, idx = self.sf, self.idx
        if not getattr(idx, "_is_next", None):
            idx._is_next = any(f.endswith("package.json") and re.search(r'"next"\s*:', open(os.path.join(idx.root, f), encoding="utf-8", errors="replace").read())
                               for f in idx.config_files) or any(re.search(r"(^|/)next\.config\.(js|mjs|ts)$", f) for f in idx.files) or "no"
        if idx._is_next == "no":
            return
        mp, ma = self.NEXT_PAGES_RX.search(sf.path), self.NEXT_APP_RX.search(sf.path)
        if not (mp or ma):
            return
        path = self._next_path(mp.group(1) if mp else (ma.group(1) or ""))
        self.facts.add("router", DET, self.ev(1), file=sf.path, local="<next>", own_prefix="", root=True)
        mod = _Module(sf)
        found = False
        for st in sf.tree.root_node.named_children:
            if st.type != "export_statement":
                continue
            for name, val in self._next_exports(st, mod):
                if (mp and name != "default") or (ma and name not in self.NEXT_METHODS):
                    continue
                found = True
                controls, attrs = self._next_handler(val, mod)
                self.facts.add("entry_point", DET, self.ev(st), file=sf.path, protocol="http", method="ANY" if mp else name, path=path, router="<next>",
                               route_controls=controls, **attrs)
        if not found:
            self.facts.add("unresolved", DET, self.ev(1), file=sf.path, detail=f"Next.js route file {sf.path} exports no recognised handler; its entry points are not modelled")
            return
        self._next_session_checks()

    def _next_exports(self, st, mod):
        """(exported name, value) for one export statement; value is a node, ('ref', text) or ('from', file, name)."""
        sf = self.sf
        decl, val = st.child_by_field_name("declaration"), st.child_by_field_name("value")
        if sf.node_text(st).startswith("export default"):
            yield "default", (decl if decl is not None else val)
            return
        if decl is not None:
            if decl.type in ("function_declaration", "generator_function_declaration") and decl.child_by_field_name("name") is not None:
                yield sf.node_text(decl.child_by_field_name("name")), decl
            elif decl.type in ("lexical_declaration", "variable_declaration"):
                for d in decl.named_children:
                    if d.type != "variable_declarator":
                        continue
                    nm, v = d.child_by_field_name("name"), d.child_by_field_name("value")
                    if nm is not None and nm.type == "identifier":
                        yield sf.node_text(nm), v
                    elif nm is not None and nm.type == "object_pattern" and v is not None:
                        for c in nm.named_children:
                            if c.type == "shorthand_property_identifier_pattern":
                                yield sf.node_text(c), ("ref", f"{_txt(sf, v)}.{sf.node_text(c)}")
                            elif c.type == "pair_pattern":
                                k, vv = c.child_by_field_name("key"), c.child_by_field_name("value")
                                if k is not None and vv is not None:
                                    yield sf.node_text(vv), ("ref", f"{_txt(sf, v)}.{sf.node_text(k)}")
            return
        src = st.child_by_field_name("source")
        for c in walk(st):
            if c.type == "export_specifier":
                nm, al = c.child_by_field_name("name"), c.child_by_field_name("alias")
                if nm is None:
                    continue
                exported, local = sf.node_text(al if al is not None else nm), sf.node_text(nm)
                if src is not None:
                    tgt = self.idx.resolve(sf, sf.node_text(src).strip("'\"`"))
                    yield exported, ("from", tgt, local)
                else:
                    yield exported, (mod.decls.get(local) if mod.decls.get(local) is not None else ("ref", local))

    def _next_handler(self, val, mod, depth=0):
        """-> (route control fact ids, handler attributes) for an exported Next.js handler value."""
        sf = self.sf
        if isinstance(val, tuple):
            if val[0] == "from":
                return [], (dict(handler_file=val[1], handler_symbol=val[2]) if val[1] else dict(handler_ref=val[2]))
            return [], dict(handler_ref=val[1][:120])
        v = _unwrap(val)
        if v is None or depth > 4:
            return [], {}
        if v.type in FUNC_ALL + ("function_declaration",):
            return [], dict(handler_span=(sf.line(v), sf.end_line(v)))
        if v.type == "call_expression" and _txt(sf, v.child_by_field_name("function")) == "NextAuth":
            return [], dict(handler_scope="file")          # the module is the handler: NextAuth(options) built at load time
        if v.type == "identifier":
            d = mod.decls.get(sf.node_text(v))
            if d is not None and not _same(d, v):
                c, a = self._next_handler(d, mod, depth + 1)
                if a:
                    return c, a
            return [], dict(handler_ref=sf.node_text(v))
        if v.type == "call_expression":            # withAuth(handler), withSentry(withAuth(async (req) => ...))
            callee = _txt(sf, v.child_by_field_name("function"))
            controls = []
            if callee.split(".")[-1] not in ("NextAuth", "Auth", "handler"):
                c = self._control(v, callee, "route")
                controls += [c] if c else []
            inner = [x for x in _args(v.child_by_field_name("arguments")) if _unwrap(x) is not None and _unwrap(x).type in FUNC_ALL + ("identifier", "call_expression")]
            if inner:
                c, a = self._next_handler(inner[0], mod, depth + 1)
                if a:
                    return controls + c, a
            return controls, dict(handler_ref=callee.split("(")[0][:120])
        if v.type == "member_expression":
            return [], dict(handler_ref=_txt(sf, v)[:120])
        return [], {}

    def _next_session_checks(self):
        """A session lookup whose absence makes the handler return 401/403, redirect or throw is authentication;
        a lookup that is only read is not."""
        sf = self.sf
        for n in self.calls:
            ftxt = _txt(sf, n.child_by_field_name("function"))
            base = ftxt.split("(")[0]
            always = ftxt in ("auth.protect", "auth().protect")          # Clerk: rejects by itself
            if always:
                base = "auth.protect"
            elif not (base in self.NEXT_SESSION_CALLS or (base == "auth" and "auth" in sf.bindings)):
                continue
            fn = n.parent
            while fn is not None and fn.type not in FUNC_ALL:
                fn = fn.parent
            if fn is None:
                continue
            if not always and not self._rejects_without(n, fn):
                continue
            self.facts.add("control", DET, self.ev(n), file=sf.path, control_kind="authn", name=base[:60], scope="handler", handler_file=sf.path)

    def _rejects_without(self, call, fn):
        sf = self.sf
        names = []
        p = call.parent
        while p is not None and p.type in ("await_expression", "parenthesized_expression", "as_expression", "member_expression"):
            p = p.parent
        if p is not None and p.type == "variable_declarator":
            nm = p.child_by_field_name("name")
            if nm is not None:
                names = [sf.node_text(nm)] if nm.type == "identifier" else [sf.node_text(c) for c in walk(nm) if c.type in ("shorthand_property_identifier_pattern", "identifier")]
        reject = re.compile(r"(status\s*:\s*40[13]|status\(\s*40[13]|\b40[13]\b|redirect\(|notFound\(|\bthrow\b|unauthori[sz]ed\(|forbidden\()", re.I)
        for c in walk(fn.child_by_field_name("body") or fn):
            if c.type != "if_statement":
                continue
            cond, cons = c.child_by_field_name("condition"), c.child_by_field_name("consequence")
            if cond is None or cons is None or not reject.search(sf.node_text(cons)):
                continue
            ct = sf.node_text(cond)
            if (call.start_byte >= cond.start_byte and call.end_byte <= cond.end_byte) or any(re.search(r"\b" + re.escape(x) + r"\b", ct) for x in names if x):
                return True
        return False

    def _prefix_option(self, args):
        """The `prefix` option of a router constructor: new Router({ prefix: '/api' })."""
        a = _args(args)
        if a and a[0].type == "object":
            v = _object_pairs(self.sf, a[0]).get("prefix")
            return (_str(self.sf, v) if v is not None else "") or ""
        return ""

    def _routers(self):
        sf, facts = self.sf, self.facts
        declared, own_prefix = {}, {}
        for n in self.calls:
            fn = n.child_by_field_name("function")
            ftxt = _txt(sf, fn)
            inner = n   # innermost call of a chain: Router().use(a).use(b)
            while True:
                f_ = inner.child_by_field_name("function")
                obj = f_.child_by_field_name("object") if f_ is not None and f_.type == "member_expression" else None
                if obj is not None and obj.type == "call_expression":
                    inner = obj
                else:
                    break
            itxt = _txt(sf, inner.child_by_field_name("function"))
            is_app = (ftxt in APP_FACTORIES and self.has_server) or bool(re.match(r"^require\(['\"](express|fastify|polka)['\"]\)$", ftxt))
            is_router = itxt in ("express.Router", "Router", "newRouter", "KoaRouter", "newKoaRouter") or itxt.endswith(".Router") or \
                bool(re.match(r"^require\(['\"](@koa/router|koa-router)['\"]\)$", itxt))      # require('koa-router')()
            if not (is_app or is_router):
                continue
            p = n.parent
            if p is not None and p.type == "new_expression":
                p = p.parent
            while p is not None and p.type in ("call_expression", "member_expression", "parenthesized_expression", "await_expression"):
                p = p.parent
            local = None
            if p is not None and p.type == "variable_declarator" and p.child_by_field_name("name") is not None and p.child_by_field_name("name").type == "identifier":
                local = sf.node_text(p.child_by_field_name("name"))
            elif is_router and p is not None and (p.type == "export_statement" or (p.type == "assignment_expression" and sf.node_text(p.child_by_field_name("left")).startswith("module.exports"))):
                local = "__default__"
            if is_router and local and p.type == "variable_declarator":
                fnode = _innermost_fn(p)       # several factories of this file build a `router` each: keep them apart
                hit = _factory_routers(self.idx, sf.path).get((fnode.start_byte, fnode.end_byte)) if fnode is not None else None
                if hit and hit[0] == local and hit[1] != local:
                    self._plugin_fns[(fnode.start_byte, fnode.end_byte)] = (local, hit[1])
                    self.router_locals.add(local)
                    local = hit[1]
            if not local or local in declared:
                continue
            declared[local] = is_app
            (self.app_locals if is_app else self.router_locals).add(local)
            if is_router:
                own_prefix[local] = self._prefix_option(inner.child_by_field_name("arguments"))
        # `new Hono()` / `new Koa()` style apps
        for n in self.declarators:
            v = n.child_by_field_name("value"); nm = n.child_by_field_name("name")
            lib_router = v is not None and nm is not None and v.type == "new_expression" and _lib_router_class(sf, _txt(sf, v.child_by_field_name("constructor")))
            if lib_router:
                self.has_server = True        # the file builds a router from a koa-router subclass (new SwaggerRouter())
            elif v is not None and nm is not None and v.type == "new_expression" and \
                    sf.bindings.get(_txt(sf, v.child_by_field_name("constructor")).split(".")[0]) in LIB_ROUTER_CLASSES and \
                    re.search(r"\b" + re.escape(sf.node_text(nm)) + r"\s*\.\s*(get|post|put|patch|delete|del|all|map|mapDir)\s*\(", sf.text):
                self.facts.add("unresolved", DET, self.ev(n), file=sf.path,
                               detail=f"'{sf.node_text(nm)}' is built by new {_txt(sf, v.child_by_field_name('constructor'))[:40]}() from "
                                      f"{sf.bindings.get(_txt(sf, v.child_by_field_name('constructor')).split('.')[0])}, a class not recognised as a router; its routes are not modelled")
            if v is not None and nm is not None and v.type == "new_expression" and self.has_server:
                ctor = _txt(sf, v.child_by_field_name("constructor"))
                if ctor in ("Hono", "Koa", "Elysia") and sf.node_text(nm) not in declared:
                    declared[sf.node_text(nm)] = True; self.app_locals.add(sf.node_text(nm))
                elif (ctor in ("Router", "KoaRouter") or lib_router) and sf.node_text(nm) not in declared:
                    declared[sf.node_text(nm)] = False; self.router_locals.add(sf.node_text(nm))
                    own_prefix[sf.node_text(nm)] = self._prefix_option(v.child_by_field_name("arguments"))
        for n in self.calls:          # koa-router: router.prefix('/p')
            fn = n.child_by_field_name("function")
            a = _args(n.child_by_field_name("arguments"))
            if fn is not None and fn.type == "member_expression" and sf.node_text(fn.child_by_field_name("property")) == "prefix" and len(a) == 1 and a[0].type == "string":
                o = sf.node_text(fn.child_by_field_name("object"))
                if o in declared and not declared[o]:
                    own_prefix[o] = _str(sf, a[0])
        for local, is_app in sorted(declared.items()):
            line = 1
            facts.add("router", DET, self.ev(line), file=sf.path, local=local, own_prefix=own_prefix.get(local) or "", root=bool(is_app))
        if self.app_locals:
            facts.add("app", DET, self.ev(1), file=sf.path, framework="express-family")
        self._declared_routers = set(declared)

    def _plugin_scopes(self):
        """Fastify plugins: in a file another file registers, the first parameter of a function that registers
        routes, hooks or plugins on it is a router, whatever its name; a function registered inline (or by
        name) in this file gets a router of its own."""
        sf = self.sf
        if self.has_server and sf.lang in ("typescript", "tsx"):
            # `function registerX(app: express.Application)`: a router per function, mounted by that function's callers
            for fn in walk(sf.tree.root_node):
                if fn.type not in FUNC_ALL:
                    continue
                p, key = _typed_app_param(sf, fn), _typed_app_key(sf, fn)
                if p and p not in self.app_locals and _registers_on(sf, fn, p):
                    self._plugin_fns[(fn.start_byte, fn.end_byte)] = (p, key)
                    self._ensure_router(key, fn, typed_app=True)
        targets = _plugin_targets(self.idx)
        if sf.path in targets:
            self.has_server = True
            for fn in walk(sf.tree.root_node):
                if fn.type not in FUNC_ALL or (fn.start_byte, fn.end_byte) in self._plugin_fns:
                    continue
                ps = _params(sf, fn)
                if ps and ps[0] and ps[0] not in self.app_locals and _registers_on(sf, fn, ps[0]):
                    self._ensure_router(ps[0], fn)
        for n in self.calls:
            fn = n.child_by_field_name("function")
            if fn is None or fn.type != "member_expression" or sf.node_text(fn.child_by_field_name("property")) != "register":
                continue
            a = _args(n.child_by_field_name("arguments"))
            v = _unwrap(a[0]) if a else None
            if v is not None and v.type == "call_expression" and _txt(sf, v.child_by_field_name("function")) in ("fp", "fastifyPlugin"):
                ia = _args(v.child_by_field_name("arguments")); v = _unwrap(ia[0]) if ia else None
            if v is not None and v.type == "identifier" and v.parent is not None:
                found, d = _scope_decl(sf, sf.node_text(v), v)
                v = _unwrap(d) if found else None
            if v is None or v.type not in FUNC_ALL:
                continue
            ps = _params(sf, v)
            if ps and ps[0]:
                key = f"{ps[0]}@{sf.line(v)}"
                self._plugin_fns[(v.start_byte, v.end_byte)] = (ps[0], key)
                self.has_server = True
                self._ensure_router(key, v)

    def _ensure_router(self, local, node, typed_app=None):
        """Routes registered on a function parameter (module.exports = app => {...}, fastify plugins)."""
        if local not in self._declared_routers:
            self._declared_routers.add(local)
            self.router_locals.add(local)
            # a parameter typed as the application itself (`{ app }: { app: express.Application }`) is the server's root
            if typed_app is None:
                typed_app = bool(re.search(r"\b" + re.escape(local) + r"\s*\??\s*:\s*(?:express\.)?(?:Application|Express)\b", self.sf.text))
            extra = {"root_unless_mounted": True} if typed_app else {}
            self.facts.add("router", DET, self.ev(node), file=self.sf.path, local=local, own_prefix="", root=typed_app, **extra)

    def _is_routerish(self, root):
        if root in self.app_locals or root in self.router_locals or root in ("Router",):
            return True
        if not (self.has_server and root in ROUTERISH and root not in self.client_locals and root not in self.store_locals and root not in self.sdk_locals):
            return False
        spec = self.sf.bindings.get(root)
        if spec is None:
            # a same-file object built by `new ApiClient()` or a factory call that names no router is a client
            for d in self.declarators:
                nm, v = d.child_by_field_name("name"), _unwrap(d.child_by_field_name("value"))
                if nm is not None and self.sf.node_text(nm) == root and v is not None and v.type in ("new_expression", "call_expression"):
                    c = v.child_by_field_name("constructor") if v.type == "new_expression" else v.child_by_field_name("function")
                    if c is not None and not re.search(r"(router|express|fastify|koa|hono|elysia|app|server|restify|polka)", self.sf.node_text(c), re.I):
                        return False
            return True
        if not spec.startswith("."):
            return spec.split("/")[0] in SERVER_PKGS            # `import api from "axios"` is a client
        tgt = self.idx.resolve(self.sf, spec)               # an imported object is a router only if its file builds one
        return bool(tgt and re.search(r"\b(express|Router|fastify|Koa|new\s+Hono|restify\.createServer)\s*\(", self.idx.files[tgt].text))

    def _file_is_router(self, target):
        """Text fallback for a mounted file whose export shape is not known: it builds a router or registers routes."""
        if not target:
            return False
        cache = self.idx.__dict__.setdefault("_js_router_text", {})
        if target not in cache:
            cache[target] = bool(ROUTER_FILE_RX.search(_strip_comments(self.idx.files[target])))
        return cache[target]

    def _value_shape(self, sf, mod, v, depth=0):
        """'router' when a value is built by a router or app factory, 'middleware' when it is a function, else None."""
        v = _unwrap(v)
        if v is None or depth > 4:
            return None
        if v.type in FUNC_ALL:
            return "middleware"
        if v.type in ("call_expression", "new_expression"):
            inner = v
            while True:      # the innermost call of a chain: express.Router().get(...).post(...)
                f_ = inner.child_by_field_name("function") if inner.type == "call_expression" else None
                obj = f_.child_by_field_name("object") if f_ is not None and f_.type == "member_expression" else None
                if obj is not None and _unwrap(obj) is not None and _unwrap(obj).type in ("call_expression", "new_expression"):
                    inner = _unwrap(obj)
                else:
                    break
            c = inner.child_by_field_name("constructor") if inner.type == "new_expression" else inner.child_by_field_name("function")
            ct = _txt(sf, c)
            if re.search(r"(^|\.)(Router|KoaRouter|express|fastify|Fastify|Koa|Hono|createServer)$", ct) or re.match(r"^require\(['\"](express|@koa/router|koa-router|fastify)['\"]\)(\.Router)?$", ct) or \
                    (inner.type == "new_expression" and _lib_router_class(sf, ct)):
                return "router"
            return None
        if v.type == "identifier" and mod is not None and sf.node_text(v) in mod.decls:
            return self._value_shape(sf, mod, mod.decls[sf.node_text(v)], depth + 1)
        return None

    def _export_shape(self, target, local=None):
        mod = _module(self.idx, target)
        if mod is None:
            return None
        v = mod.value(local) if local and local in mod.exports else None
        if v is None:
            v = mod.value("default")
        return self._value_shape(mod.sf, mod, v)

    def _function_of(self, node, depth=0):
        """(source file, function node) a middleware reference names: a same-file function or an imported one."""
        sf = self.sf
        node = _unwrap(node)
        if node is None or depth > 3:
            return None
        if node.type in FUNC_ALL:
            return sf, node
        if node.type == "identifier":
            name = sf.node_text(node)
            found, v = _scope_decl(sf, name, node)
            if found:
                v = _unwrap(v)
                return (sf, v) if v is not None and v.type in FUNC_ALL else None
            tgt, v = _imported_value(self.idx, sf, name)
            v = _unwrap(v)
            return (self.idx.files[tgt], v) if v is not None and v.type in FUNC_ALL else None
        if node.type == "member_expression":
            obj, prop = node.child_by_field_name("object"), node.child_by_field_name("property")
            if obj is not None and obj.type == "identifier" and prop is not None:
                tgt, v = _imported_value(self.idx, sf, sf.node_text(obj), sf.node_text(prop))
                v = _unwrap(v)
                return (self.idx.files[tgt], v) if v is not None and v.type in FUNC_ALL else None
        return None

    def _twilio_options(self, node):
        """-> (argument text, conditional) for twilio.webhook(..): the arguments with an options object (inline,
        bound to an identifier or member chain, or spread into a literal) reduced to its `validate` setting, which
        is resolved through bindings. `conditional` when that setting is not a literal (an environment test, a
        binding or spread that cannot be resolved): validation may be off, so the control is not unconditional."""
        al = node.child_by_field_name("arguments")
        if al is None:
            return "", False
        parts, cond = [], False
        for a in _args(al):
            a = _unwrap(a)
            if a.type == "member_expression" and re.match(r"process\s*\.\s*env\b", self.sf.node_text(a)):
                parts.append(self.sf.node_text(a)); continue          # the auth token from the environment
            if a.type in ("string", "template_string"):
                parts.append(self.sf.node_text(a)); continue
            vsf, v = (self.sf, a) if a.type == "object" else self._bound_value(self.sf, a, 0) if a.type in ("identifier", "member_expression") else (None, None)
            if v is None:
                prop = a.child_by_field_name("property") if a.type == "member_expression" else None
                if prop is not None and re.search(r"(?i)token|secret|key$", self.sf.node_text(prop)):
                    parts.append(self.sf.node_text(a)); continue      # config.authToken: the token, not the options
                if a.type == "identifier" and re.search(r"(?i)token|secret|key$", self.sf.node_text(a)):
                    parts.append(self.sf.node_text(a)); continue
                cond = True; continue                                 # options whose `validate` setting is unknown
            if v.type != "object":
                if v.type not in ("string", "template_string", "member_expression", "call_expression", "binary_expression"):
                    cond = True
                parts.append(vsf.node_text(v)); continue
            val, c = self._twilio_validate(vsf, v, 0)
            cond = cond or c
            if val is not None:
                parts.append(f"{{ validate: {val} }}")
        return ", ".join(parts), cond

    def _twilio_validate(self, sf, obj, depth):
        """-> ('true' | 'false' | None, conditional) for the `validate` property of an options object literal; the
        last setting wins (spread elements included, as in JavaScript)."""
        val, cond = None, False
        if depth > 4:
            return None, True
        for ch in obj.named_children:
            if ch.type == "spread_element":
                e = ch.named_children[0] if ch.named_children else None
                ssf, sv = self._bound_value(sf, e, depth + 1) if e is not None else (None, None)
                sv = _unwrap(sv)
                if sv is not None and sv.type == "object":
                    v2, c2 = self._twilio_validate(ssf, sv, depth + 1)
                    if v2 is not None or c2:
                        val, cond = v2, c2
                else:
                    val, cond = None, True                     # a spread that cannot be read may set validate
                continue
            if ch.type == "shorthand_property_identifier" and sf.node_text(ch) == "validate":
                vnode, vsf = ch, sf
            elif ch.type == "pair" and sf.node_text(ch.child_by_field_name("key")).strip("'\"`") == "validate":
                vnode, vsf = _unwrap(ch.child_by_field_name("value")), sf
            else:
                continue
            if vnode is not None and vnode.type in ("true", "false"):
                val, cond = vsf.node_text(vnode), False
                continue
            if vnode is not None and vnode.type in ("identifier", "member_expression", "shorthand_property_identifier"):
                if vnode.type == "shorthand_property_identifier":
                    found, d = _scope_decl(vsf, "validate", vnode)
                    rsf, rv = (vsf, _unwrap(d)) if found else self._imported_binding(vsf, "validate")
                    if rv is not None and rv.type in ("identifier", "member_expression"):
                        rsf, rv = self._bound_value(rsf, rv, depth + 1)
                else:
                    rsf, rv = self._bound_value(vsf, vnode, depth + 1)
                rv = _unwrap(rv)
                if rv is not None and rv.type in ("true", "false"):
                    val, cond = rsf.node_text(rv), False
                    continue
            val, cond = None, True                             # an environment test, a computed or unknown value
        return val, cond

    def _imported_binding(self, sf, name):
        tgt, v = _imported_value(self.idx, sf, name)
        return (self.idx.files.get(tgt) if tgt else None), (_unwrap(v) if v is not None else None)

    def _bound_value(self, sf, node, depth):
        """-> (file, value node) an identifier or a member chain (config.twilio) is bound to, following local
        declarations, imports and object-literal properties; (None, None) when it cannot be resolved."""
        node = _unwrap(node)
        if node is None or depth > 4:
            return None, None
        if node.type == "identifier":
            found, v = _scope_decl(sf, sf.node_text(node), node)
            vsf = sf
            if not found:
                tgt, v = _imported_value(self.idx, sf, sf.node_text(node))
                vsf = self.idx.files.get(tgt) if tgt else None
            v = _unwrap(v) if v is not None else None
            if v is None or vsf is None:
                return None, None
            if v.type == "identifier" or (v.type == "member_expression" and not re.match(r"process\s*\.\s*env\b", vsf.node_text(v))):
                return self._bound_value(vsf, v, depth + 1)
            return vsf, v
        if node.type == "member_expression":
            obj, prop = node.child_by_field_name("object"), node.child_by_field_name("property")
            if obj is None or prop is None:
                return None, None
            osf, ov = self._bound_value(sf, obj, depth + 1)
            if ov is None or ov.type != "object":
                return None, None
            name = sf.node_text(prop)
            for ch in ov.named_children:
                if ch.type == "pair":
                    k = ch.child_by_field_name("key")
                    if k is not None and osf.node_text(k).strip("'\"`") == name:
                        val = _unwrap(ch.child_by_field_name("value"))
                        if val is not None and (val.type == "identifier" or (val.type == "member_expression" and not re.match(r"process\s*\.\s*env\b", osf.node_text(val)))):
                            return self._bound_value(osf, val, depth + 1)
                        return (osf, val) if val is not None else (None, None)
            return None, None
        return None, None

    def _control(self, node, text, scope, router=None, path_prefix=None, ordered=True, order=None, kind=None):
        text = text.split("\n")[0][:80]
        name = text.split("(")[0]
        args = text[len(name):].strip("()") if "(" in text else ""
        cond_opts = False
        if name == "twilio.webhook" and node.type == "call_expression" and not kind:
            args, cond_opts = self._twilio_options(node)
        kind = kind or classify_control(name, args)
        if not kind:
            return None
        if kind in ("authn", "authz") and node.type == "identifier":
            # an imported or local constant built by a call configured not to enforce, e.g. koaJwt({ passthrough: true })
            found, v = _scope_decl(self.sf, name, node)
            vsf = self.sf
            if not found:
                tgt, v = _imported_value(self.idx, self.sf, name)
                vsf = self.idx.files.get(tgt) if tgt else None
            v = _unwrap(v) if v is not None else None
            if v is not None and vsf is not None and v.type == "call_expression" and _OPTIONAL_ARGS_RX.search(vsf.node_text(v)):
                self.facts.add("unresolved", DET, self.ev(node), file=self.sf.path,
                               detail=f"middleware '{name[:60]}' is configured not to reject unauthenticated requests; it is not counted as an {kind} control")
                return None
        if kind in ("authn", "authz") and node.type in ("identifier", "member_expression"):
            hit = self._function_of(node)
            if hit and _never_blocks(*hit):
                self.facts.add("unresolved", DET, self.ev(node), file=self.sf.path,
                               detail=f"middleware '{name[:60]}' never rejects a request (it only annotates the request and calls next()); it is not counted as an {kind} control")
                return None
        attrs = dict(file=self.sf.path, control_kind=kind, name=name[:60], scope=scope)
        m = re.match(r"^passport\.(?:authenticate|authorize)\(\s*['\"]([\w-]+)['\"]", text)
        if m:
            attrs["strategy"] = m.group(1)            # links an OAuth callback route to the strategy's verify callback
        if scope == "router":
            attrs.update(router=router, path_prefix=path_prefix, ordered=ordered, conditional=_in_condition(node))
            if order:
                attrs["order"] = order
            attrs.update(self._unless_options(node))
        if cond_opts:
            attrs["conditional"] = True              # its options may turn enforcement off (twilio.webhook validate)
        return self.facts.add("control", DET, self.ev(node), **attrs)

    def _unless_options(self, node):
        """koa-unless / express-unless: `mw(...).unless({ path, method, ext, custom })` skips the middleware for the
        listed requests. A path is a string (exact match) or a RegExp (tested against the path), or a list of
        them -> {unless_paths}; methods -> a conditional control skipped only for those methods; anything that
        cannot be read statically (custom, ext, a variable) leaves the control conditional."""
        sf = self.sf
        node = _unwrap(node)
        if node is None or node.type != "call_expression":
            return {}
        f = node.child_by_field_name("function")
        if f is None or f.type != "member_expression" or sf.node_text(f.child_by_field_name("property")) != "unless":
            return {}
        a = _args(node.child_by_field_name("arguments"))
        opts = _unwrap(a[0]) if a else None
        if opts is None or opts.type != "object":
            return {"conditional": True}
        pairs = _object_pairs(sf, opts)
        out, cond, methods = {}, False, None
        for k, v in pairs.items():
            v = _unwrap(v)
            if k == "path" and v is not None:
                items = _args(v) if v.type == "array" else [v]
                paths = []
                for it in items:
                    it = _unwrap(it)
                    if it is not None and it.type == "string":
                        paths.append({"exact": _str(sf, it)})
                    elif it is not None and it.type == "regex":
                        pat, fl = it.child_by_field_name("pattern"), it.child_by_field_name("flags")
                        paths.append({"regex": sf.node_text(pat) if pat is not None else "", "flags": sf.node_text(fl) if fl is not None else ""})
                    else:
                        cond = True                    # { url, methods } entries or a computed value
                if paths:
                    out["unless_paths"] = paths
            elif k == "method" and v is not None:
                ms = [_str(sf, x) for x in (_args(v) if v.type == "array" else [v]) if _unwrap(x) is not None and _unwrap(x).type == "string"]
                if ms and len(ms) == len(_args(v) if v.type == "array" else [v]):
                    methods = sorted({m.upper() for m in ms if m})
                else:
                    cond = True
            elif k == "useOriginalUrl":
                if v is not None and sf.node_text(v) == "false":
                    out["unless_relative"] = True      # tested against req.url: the path below the mount point
                elif v is None or sf.node_text(v) != "true":
                    cond = True
            else:
                cond = True
        if methods and not cond:
            out["skip_methods"] = methods          # skipped only for these methods: unconditional for the others
        if cond or methods:
            out["conditional"] = True
        return out

    def _handler(self, handler, depth=0):
        """Entry-point handler attributes for an inline function, a reference, a wrapper call or a handler factory call."""
        sf = self.sf
        handler = _unwrap(handler)
        if handler is None or depth > 4:
            return {}
        if handler.type in FUNC_NODES:
            return dict(handler_span=(sf.line(handler), sf.end_line(handler)))
        if handler.type == "call_expression":      # wrapper(handlerRef), wrapper(async () => ...), factory()
            a = handler.child_by_field_name("arguments")
            inner = [x for x in _args(a) if _unwrap(x) is not None and _unwrap(x).type in FUNC_NODES + ("identifier", "member_expression", "call_expression")]
            for x in reversed(inner):
                r = self._handler(x, depth + 1)
                if r:
                    return r
            callee = handler.child_by_field_name("function")
            ct = _txt(sf, callee)
            if callee is not None and callee.type in ("identifier", "member_expression") and not ct.startswith("require") and re.match(r"^[\w$.]+$", ct):
                return self._factory_handler(callee, ct)
            return {}
        if handler.type in ("identifier", "member_expression"):
            return dict(handler_ref=sf.node_text(handler)[:120])
        return {}

    def _factory_handler(self, callee, ct):
        """`app.post('/login', login())`: the handler is the function the factory returns."""
        hit = self._function_of(callee)
        if hit:
            fsf, fn = hit
            ret = _returned_function(fsf, fn)
            if ret is not None and (fsf.line(ret), fsf.end_line(ret)) != (fsf.line(fn), fsf.end_line(fn)):
                return dict(handler_file=fsf.path, handler_symbol=f"<anon:{fsf.line(ret)}>", handler_ref=ct[:120])
        return dict(handler_ref=ct[:120])

    def _is_middleware(self, a):
        """A use()/all() argument that passes the request on: a named control, or a function that calls its `next`."""
        sf = self.sf
        a = _unwrap(a)
        if a is None:
            return False
        if a.type in ("identifier", "member_expression", "call_expression") and classify_control(sf.node_text(a).split("(")[0].split("\n")[0]):
            return True
        hit = self._function_of(a)
        if not hit:
            return False
        fsf, fn = hit
        ps = _params(fsf, fn)
        nxt = ps[2] if len(ps) >= 3 else (ps[1] if len(ps) == 2 and ps[1] in ("next", "nxt", "done") else None)
        if not nxt:
            return False
        body = fn.child_by_field_name("body")
        return any(c.type == "call_expression" and c.child_by_field_name("function") is not None and fsf.node_text(c.child_by_field_name("function")) == nxt for c in walk(body))

    def _owner_of(self, n, owner):
        """A call on the parameter of a same-file plugin function belongs to that plugin's router."""
        if owner in self.app_locals or not self._plugin_fns:
            return owner
        p = n.parent
        while p is not None:
            key = self._plugin_fns.get((p.start_byte, p.end_byte))
            if key and key[0] == owner:
                return key[1]
            p = p.parent
        return owner

    def _in_request_handler(self, node):
        """The call sits inside a request handler: a function with (req, res)-style parameters, or a function
        passed to a route registration."""
        sf = self.sf
        p = node.parent
        while p is not None:
            if p.type in FUNC_ALL:
                ps = _params(sf, p)
                if ps and (ps[0] in ("req", "request", "_req") and any(x in ("res", "response", "reply", "_res") for x in ps[1:])) or ps[:2] == ["ctx", "next"]:
                    return True
                q = p.parent; hops = 0
                while q is not None and q.type in ("arguments", "array", "call_expression", "parenthesized_expression") and hops < 6:
                    if q.type == "call_expression":
                        f = q.child_by_field_name("function")
                        if f is not None and f.type == "member_expression" and sf.node_text(f.child_by_field_name("property")) in HTTP_VERBS:
                            a0 = _args(q.child_by_field_name("arguments"))
                            if a0 and a0[0].type in ("string", "template_string") and _str(sf, a0[0]).startswith("/"):
                                return True
                    q = q.parent; hops += 1
            p = p.parent
        return False

    def _paths(self, node):
        return _static_strings(self.idx, self.sf, node)

    @staticmethod
    def _wild(p):
        return p is not None and bool(re.search(r"(^|/)(\*\w*|\{\*\w+\}|\(\.\*\))$", p))

    @staticmethod
    def _unwild(p):
        """'/api/*' -> '/api', '*' -> None: a wildcard use() path scopes to its prefix."""
        if p is None:
            return None
        q = re.sub(r"/?(\*\w*|\{\*\w+\}|\(\.\*\))$", "", p)
        return q or None

    def _mount(self, at_node, owner, prefixes, child_file, child_local):
        sf = self.sf
        self.facts.add("router_mount", DET, self.ev(at_node), file=sf.path, parent=owner, prefix=prefixes[0] or "", child_file=child_file, child_local=child_local, order=_pos(sf, at_node))
        if len(prefixes) > 1:
            self.facts.add("unresolved", DET, self.ev(at_node), file=sf.path, detail=f"router '{sf.node_text(at_node)[:40]}' is mounted at several prefixes ({', '.join(p or '/' for p in prefixes)}); only {prefixes[0]} is modelled")

    def _factory_mount(self, cf, has_args=True):
        """(file, child_local) of the router built by the function a call's callee names (a same-file or imported
        function, or `mod.fn` on an imported module), when that function's body builds a router; else None."""
        sf = self.sf
        if cf.type == "identifier":
            cname = sf.node_text(cf)
            found, fnode = _scope_decl(sf, cname, cf)
            ffile = sf.path if found else None
            if not found:
                ffile, fnode = _imported_value(self.idx, sf, cname)
            fnode = _unwrap(fnode)
            if fnode is not None and fnode.type in FUNC_ALL and ffile:
                shape = _factory_shape(self.idx, ffile, fnode)
                return (ffile, shape[1]) if shape else None
            if not found and not has_args:
                ftgt = self.resolve_local(cname)                 # the function is not resolvable: the old file-level test
                if ftgt and self._file_is_router(ftgt) and not classify_control(cname):
                    return ftgt, None
            return None
        obj, prop = cf.child_by_field_name("object"), cf.child_by_field_name("property")
        if obj is None or prop is None or obj.type != "identifier" or not sf.bindings.get(sf.node_text(obj), "").startswith("."):
            return None
        ffile, fnode = _imported_value(self.idx, sf, sf.node_text(obj), member=sf.node_text(prop))
        fnode = _unwrap(fnode)
        if fnode is not None and fnode.type in ("identifier", "shorthand_property_identifier") and ffile in self.idx.files:
            fsf = self.idx.files[ffile]                          # { publicRoutes, adminRoutes }: the module's own binding
            found, d = _scope_decl(fsf, fsf.node_text(fnode), fnode)
            fnode = _unwrap(d) if found else None
        if fnode is not None and fnode.type in FUNC_ALL and ffile:
            shape = _factory_shape(self.idx, ffile, fnode)
            return (ffile, shape[1]) if shape else None
        return None

    def _use(self, n, reg, owner, nargs):
        sf, facts = self.sf, self.facts
        paths, rest = None, nargs
        if nargs and nargs[0].type in ("string", "template_string", "array"):
            paths = self._paths(nargs[0]) or ([_str(sf, nargs[0])] if nargs[0].type != "array" else None)
            rest = nargs[1:]
        elif nargs and nargs[0].type in ("identifier", "member_expression"):
            pv = self._paths(nargs[0])
            if pv and all(p.startswith("/") for p in pv):
                paths, rest = pv, nargs[1:]
        if owner not in self._declared_routers:
            self._ensure_router(owner, reg)
        raw = paths[0] if paths else None
        prefixes = [self._unwild(p) for p in paths] if paths else [None]
        flat = []
        for a in rest:
            flat += _args(a) if a.type == "array" else [a]
        for a in flat:
            if a.type in FUNC_NODES:
                continue
            at = sf.node_text(a).split("\n")[0][:80]
            if a.type == "call_expression":
                cf = a.child_by_field_name("function")
                if cf is not None and cf.type == "member_expression" and not _args(a.child_by_field_name("arguments")):
                    cobj, cprop = cf.child_by_field_name("object"), sf.node_text(cf.child_by_field_name("property"))
                    if cprop == "allowedMethods":
                        continue                              # koa-router 405/501 responder: neither a mount nor a control
                    if cprop in ("routes", "middleware") and cobj is not None and cobj.type == "identifier":
                        ct = sf.node_text(cobj)
                        tgt = self.resolve_local(ct)
                        if ct in self.router_locals and not tgt:
                            self._mount(a, owner, prefixes, sf.path, ct); continue
                        if tgt and (self._export_shape(tgt, ct) == "router" or (self._export_shape(tgt, ct) is None and self._file_is_router(tgt))):
                            self._mount(a, owner, prefixes, tgt, None); continue
                if _txt(sf, a.child_by_field_name("function")) == "require":
                    ra = a.child_by_field_name("arguments")
                    spec = _str(sf, _args(ra)[0]) if _args(ra) else None
                    tfile = self.idx.resolve(sf, spec) if spec else None
                    if tfile:
                        shape = self._export_shape(tfile)
                        mname = _module_local_name(spec)
                        if shape == "middleware" or (shape is None and not self._file_is_router(tfile)):
                            if classify_control(mname):
                                self._control(a, mname, "router", router=owner, path_prefix=prefixes[0], order=_pos(sf, a))
                                continue
                        self._mount(a, owner, prefixes, tfile, None)
                        continue
                if cf is not None and cf.type in ("identifier", "member_expression"):
                    # app.use('/api', routes(db)) / routes.adminRoutes(): a router factory, judged by the called
                    # function's own body (a file may hold middleware factories next to a router factory), and
                    # mounted as that function's router
                    hit = self._factory_mount(cf, bool(_args(a.child_by_field_name("arguments"))))
                    if hit:
                        self._mount(a, owner, prefixes, hit[0], hit[1]); continue
            if a.type == "identifier" and at not in self.router_locals and at not in self.app_locals and not self.resolve_local(at):
                found, d = _scope_decl(sf, at, a)          # const admin = makeAdmin(db); app.use('/admin', auth, admin)
                d = _unwrap(d) if found else None
                if d is not None and d.type == "call_expression":
                    dcf = d.child_by_field_name("function")
                    hit = self._factory_mount(dcf, bool(_args(d.child_by_field_name("arguments")))) if dcf is not None and dcf.type in ("identifier", "member_expression") else None
                    if hit:
                        self._mount(a, owner, prefixes, hit[0], hit[1]); continue
            if a.type == "identifier":
                target = self.resolve_local(at)
                if at in self.app_locals and at != owner and not target:
                    self._mount(a, owner, prefixes, sf.path, at); continue        # app.use('/admin', admin): an express() sub-app
                if at in self.router_locals and not target:
                    self._mount(a, owner, prefixes, sf.path, self._owner_of(a, at)); continue
                if target:
                    shape = self._export_shape(target, at)
                    if shape == "router" or (shape is None and (self._file_is_router(target) or (raw and re.search(r"rout", at, re.I) and not classify_control(at)))):
                        self._mount(a, owner, prefixes, target, None); continue
                elif raw and re.search(r"rout", at, re.I) and not classify_control(at):
                    self._mount(a, owner, prefixes, sf.path, None); continue
            made = [self._control(a, at, "router", router=owner, path_prefix=p, order=_pos(sf, a)) for p in prefixes]
            if not any(made):
                self._route_hook(a, "use", router=owner, path_prefix=prefixes[0])
            if re.match(r"cors\(\s*\)", at) or re.search(r"origin:\s*(['\"]\*['\"]|true)", sf.node_text(a)):
                facts.add("weakness", DET, self.ev(a), file=sf.path, weakness_kind="permissive_cors", name="cors() with default or wildcard origin")

    def _route_hook(self, node, scope, **attrs):
        """Middleware that is not a control (a user loader, a router.param loader) still runs for the routes it
        covers, so what it reads and writes belongs to their reach."""
        if node.type not in ("identifier", "member_expression") + FUNC_NODES:
            return
        hit = (self.sf, node) if node.type in FUNC_NODES else self._function_of(node)
        if hit:
            attrs.update(fn_file=hit[0].path, fn_span=(hit[0].line(hit[1]), hit[0].end_line(hit[1])))
        self.facts.add("route_hook", DET, self.ev(node), file=self.sf.path, ref=self.sf.node_text(node).split("\n")[0][:80], scope=scope,
                       **{k: v for k, v in attrs.items() if v is not None})

    def _hooks(self, v, scope, router=None, ordered=True):
        """Controls from a Fastify hook value: references and calls by name; an inline function whose body
        rejects the request is an authentication hook unless it exempts some URLs."""
        sf = self.sf
        out = []
        items = _args(v) if v.type == "array" else [v]
        for x in items:
            x = _unwrap(x)
            if x is None:
                continue
            if x.type in ("identifier", "member_expression", "call_expression"):
                c = self._control(x, sf.node_text(x), scope, router=router, ordered=ordered)
            elif x.type in FUNC_NODES:
                body = sf.node_text(x)
                if not re.search(r"(jwtVerify\(|\.code\(\s*40[13]\s*\)|\.status\(\s*40[13]\s*\)|\.unauthorized\(|\.forbidden\(|Unauthorized\()", body):
                    continue
                exempt = bool(re.search(r"if\s*\([^)]*\b(url|routerPath|routeOptions|routeConfig|originalUrl|path)\b[^)]*\)\s*(\{\s*)?return\b", body))
                if exempt and scope == "route":
                    continue
                attrs = dict(file=sf.path, control_kind="authn", name="inline request hook", scope=scope)
                if scope == "router":
                    attrs.update(router=router, path_prefix=None, ordered=ordered, conditional=exempt or _in_condition(x))
                c = self.facts.add("control", DET, self.ev(x), **attrs)
            else:
                c = None
            if c:
                out.append(c)
        return out

    def _register(self, n, reg, root, owner, nargs):
        """fastify.register(plugin, { prefix }): a project plugin is a mounted router; a package plugin is a
        control only through FASTIFY_PLUGINS (plugins such as @fastify/jwt only decorate the instance)."""
        sf, facts = self.sf, self.facts
        a0 = _unwrap(nargs[0])
        opts = nargs[1] if len(nargs) > 1 and nargs[1].type == "object" else None
        prefix = ""
        if opts is not None:
            pv = _object_pairs(sf, opts).get("prefix"); prefix = (_str(sf, pv) if pv is not None else "") or ""
        if a0 is not None and a0.type == "call_expression" and _args(a0.child_by_field_name("arguments")):
            ct = _txt(sf, a0.child_by_field_name("function"))
            if ct in ("fp", "fastifyPlugin") or sf.bindings.get(ct) == "fastify-plugin":
                a0, prefix = _unwrap(_args(a0.child_by_field_name("arguments"))[0]), ""    # fp() plugins are not encapsulated
        if owner not in self._declared_routers:
            self._ensure_router(owner, reg)
        target, spec = None, None
        if a0 is not None and a0.type == "call_expression" and _txt(sf, a0.child_by_field_name("function")) == "require":
            ra = _args(a0.child_by_field_name("arguments"))
            spec = _str(sf, ra[0]) if ra else None
            target = self.idx.resolve(sf, spec) if spec else None
        elif a0 is not None and a0.type in ("identifier", "member_expression"):
            spec = sf.bindings.get(sf.node_text(a0).split(".")[0])
            target = self.resolve_local(sf.node_text(a0))
            if not target and a0.type == "identifier" and not spec:
                key = self._plugin_fn_key(a0)
                if key:
                    facts.add("router_mount", DET, self.ev(reg), file=sf.path, parent=owner, prefix=prefix, child_file=sf.path, child_local=key, order=_pos(sf, reg))
                    return
        elif a0 is not None and a0.type in FUNC_NODES:
            key = self._plugin_fns.get((a0.start_byte, a0.end_byte))
            if key:
                facts.add("router_mount", DET, self.ev(reg), file=sf.path, parent=owner, prefix=prefix, child_file=sf.path, child_local=key[1], order=_pos(sf, reg))
            return
        if target:
            if self._export_is_fp(target):
                prefix = ""
            facts.add("router_mount", DET, self.ev(reg), file=sf.path, parent=owner, prefix=prefix, child_file=target, child_local=None, order=_pos(sf, reg))
            return
        pkg = (spec or "").split(":")[0]
        if pkg in ("@fastify/autoload", "fastify-autoload"):
            self._autoload(reg, owner, opts)
            return
        self._provided_routes(reg, owner, pkg, opts)
        kind = FASTIFY_PLUGINS.get(pkg)
        if kind:
            facts.add("control", DET, self.ev(reg), file=sf.path, control_kind=kind, name=pkg, scope="router", router=owner, path_prefix=None, ordered=False, conditional=_in_condition(n))
            sm = re.search(r"\bstore\s*:\s*([A-Z]\w*)\b", sf.node_text(opts)) if kind == "rate_limit" and opts is not None else None
            if sm and re.search(r"\bclass\s+" + sm.group(1) + r"\b", sf.text):      # a custom rate-limit store runs for every limited route
                facts.add("route_hook", DET, self.ev(reg), file=sf.path, ref=sm.group(1) + ".incr", scope="use", skip_flag="no_rate_limit")
            if kind == "cors":
                origin = _object_pairs(sf, opts).get("origin") if opts is not None else None
                if origin is None or re.match(r"^(['\"]\*['\"]|true)$", sf.node_text(origin)):
                    facts.add("weakness", DET, self.ev(reg), file=sf.path, weakness_kind="permissive_cors", name=f"{pkg} with default or wildcard origin")

    def _provided_routes(self, reg, owner, pkg, opts):
        """Routes a Fastify plugin registers itself (its handler is library code): docs UI, static files, OAuth start."""
        sf = self.sf
        pairs = _object_pairs(sf, opts) if opts is not None else {}
        opt = lambda k: (_str(sf, pairs[k]) if k in pairs else None)
        routes = []
        if pkg in ("@fastify/swagger-ui", "fastify-swagger-ui") or (pkg in ("fastify-swagger", "@fastify/swagger") and "exposeRoute" in pairs and sf.node_text(pairs["exposeRoute"]) == "true"):
            pre = (opt("routePrefix") or "/documentation").rstrip("/")
            routes = [(pre or "/", True), (pre + "/json", True), (pre + "/yaml", True), (pre + "/uiConfig", True), (pre + "/initOAuth", True), (pre + "/*", True)]
        elif pkg in ("@fastify/static", "fastify-static"):
            if "serve" in pairs and sf.node_text(pairs["serve"]) == "false":
                return          # serve: false only decorates reply.sendFile; no route is registered
            routes = [((opt("prefix") or "").rstrip("/") + "/*", False)]
        elif pkg in ("@fastify/oauth2", "fastify-oauth2") and opt("startRedirectPath") and "${" not in opt("startRedirectPath"):
            routes = [(opt("startRedirectPath"), False)]
        for path, infra in routes:
            self.facts.add("entry_point", DET, self.ev(reg), file=sf.path, protocol="http", method="GET", path=path, router=owner,
                           handler_scope="provided", provided_by=pkg, infrastructure=infra, order=_pos(sf, reg), **({"conditional": True} if _in_condition(reg) else {}))

    def _swagger_routers(self):
        """Locals that koa-swagger-decorator turned into a swagger router: built by `new SwaggerRouter()` or
        passed to its `wrapper(router)`, which adds `.swagger()` to a koa-router."""
        if getattr(self, "_swagger_locals", None) is None:
            sf, out = self.sf, set()
            self._swagger_ctor_opts = {}
            for d in self.declarators:
                nm, v = d.child_by_field_name("name"), _unwrap(d.child_by_field_name("value"))
                if nm is not None and nm.type == "identifier" and v is not None and v.type == "new_expression" and _lib_router_class(sf, _txt(sf, v.child_by_field_name("constructor"))):
                    out.add(sf.node_text(nm))
                    ca = _args(v.child_by_field_name("arguments"))
                    if len(ca) > 1:     # new SwaggerRouter(routerOpts, swaggerOpts): swaggerOpts win over swagger()'s argument
                        self._swagger_ctor_opts[sf.node_text(nm)] = _unwrap(ca[1])
            for c in self.calls:
                f = c.child_by_field_name("function")
                ft = _txt(sf, f)
                root, _, member = ft.partition(".")
                if sf.bindings.get(root) != "koa-swagger-decorator":
                    continue
                orig = _import_original(sf, root)
                if (member == "" and orig == "wrapper") or (member == "wrapper" and orig in ("*", "default")):
                    a = _args(c.child_by_field_name("arguments"))
                    if a and a[0].type == "identifier":
                        out.add(sf.node_text(a[0]))
            self._swagger_locals = out
        return self._swagger_locals

    def _swagger_docs(self, n, reg, owner, nargs, root=None):
        """koa-swagger-decorator `router.swagger(opts)` registers GET swaggerJsonEndpoint ('/swagger-json') and
        GET swaggerHtmlEndpoint ('/swagger-html') on the router (handled by the library). SwaggerRouter.swagger()
        runs Object.assign(options, this.swaggerOpts), so the constructor's second argument overrides opts."""
        sf = self.sf
        opts = _unwrap(nargs[0]) if nargs else None
        pairs = _object_pairs(sf, opts) if opts is not None and opts.type == "object" else {}
        ctor = self._swagger_ctor_opts.get(root) if root is not None else None
        ctor_opaque = False
        if ctor is not None:
            if ctor.type == "object":
                pairs = {**pairs, **_object_pairs(sf, ctor)}
                for ch in ctor.named_children:
                    if ch.type == "spread_element":
                        ctor_opaque = True
                    elif ch.type == "shorthand_property_identifier":
                        pairs[sf.node_text(ch)] = ch     # a variable, not a literal: unresolved
            elif sf.node_text(ctor) not in ("undefined", "null"):
                ctor_opaque = True      # swaggerOpts not a literal: either endpoint may be overridden
        if owner not in self._declared_routers:
            self._ensure_router(owner, reg)
        for key, default in (("swaggerJsonEndpoint", "/swagger-json"), ("swaggerHtmlEndpoint", "/swagger-html")):
            path = default
            if key in pairs:
                path = _str(sf, pairs[key]) if pairs[key] is not None and pairs[key].type == "string" else None
            if ctor_opaque:
                path = None
            if not path or not path.startswith("/"):
                self.facts.add("unresolved", DET, self.ev(reg), file=sf.path, detail=f"koa-swagger-decorator {key} at {sf.path}:{sf.line(reg)} is not a literal path; that route is not modelled")
                continue
            self.facts.add("entry_point", DET, self.ev(reg), file=sf.path, protocol="http", method="GET", path=path, router=owner,
                           handler_scope="provided", provided_by="koa-swagger-decorator", infrastructure=True, order=_pos(sf, reg),
                           **({"conditional": True} if _in_condition(n) else {}))

    def _swagger_map(self, n, reg, owner, root, verb, nargs):
        """koa-swagger-decorator `router.map(Class)` / `router.mapDir(dir)`: every static method decorated with
        `@request(method, path)` of the class (of every class exported by a file under dir) is registered as
        router[method](@prefix + path, ...@middlewaresAll, ...@middlewares, handler). A class or directory that
        cannot be resolved is a gap. A route this router registers explicitly before the mapping is not repeated (the
        explicit one serves it); one registered after it is kept, since the mapped copy answers first."""
        sf, idx = self.sf, self.idx
        if owner not in self._declared_routers:
            self._ensure_router(owner, reg)
        classes = []                                   # (file, class node, decorator holder)
        a0 = _unwrap(nargs[0]) if nargs else None
        if verb == "map" and a0 is not None and a0.type == "identifier":
            found, d = _scope_decl(sf, sf.node_text(a0), a0)
            cf, d = (sf.path, d) if found else _imported_value(idx, sf, sf.node_text(a0))
            d = _unwrap(d)
            if d is not None and d.type in ("class_declaration", "class", "abstract_class_declaration") and cf in idx.files:
                classes.append((cf, d))
        elif verb == "mapDir" and a0 is not None:
            parts = [_str(sf, x) for x in ([a0] + _args(a0.child_by_field_name("arguments")) if a0.type == "call_expression" else [a0])
                     if x.type == "string"]
            uses_dirname = "__dirname" in sf.node_text(a0)
            if parts or uses_dirname:
                base = os.path.dirname(sf.path) if uses_dirname or (parts and parts[0].startswith(".")) else ""
                d = os.path.normpath(os.path.join(base, *parts)).replace(os.sep, "/")
                d = "" if d == "." else d
                for f in idx.files:
                    if (not d or f.startswith(d + "/")) and idx.files[f].lang in JS_LANGS and f != sf.path:
                        fsf = idx.files[f]
                        for c in walk(fsf.tree.root_node):
                            if c.type in ("class_declaration", "abstract_class_declaration") and c.parent is not None and c.parent.type == "export_statement":
                                classes.append((f, c))
                if not classes and not any(not d or f.startswith(d + "/") for f in idx.files):
                    classes = None
            else:
                classes = None
        if not classes:
            if classes is None or verb == "map":
                self.facts.add("unresolved", DET, self.ev(reg), file=sf.path,
                               detail=f"koa-swagger-decorator {verb}({sf.node_text(a0)[:40] if a0 is not None else ''}) at {sf.path}:{sf.line(reg)}: "
                                      f"the routes it maps from decorated classes could not be resolved; they are not modelled")
            return
        explicit = set()
        for c in self.calls:                          # router.get('/users', ...) registered before the mapping
            if c.start_byte >= n.start_byte:
                continue
            f_ = c.child_by_field_name("function")
            if f_ is not None and f_.type == "member_expression" and _txt(sf, f_.child_by_field_name("object")) == root:
                v = sf.node_text(f_.child_by_field_name("property"))
                ca = _args(c.child_by_field_name("arguments"))
                if v in HTTP_VERBS and ca and ca[0].type == "string":
                    explicit.add((v.upper(), (_str(sf, ca[0]) or "/").rstrip("/") or "/"))
        for cf, cls in classes:
            csf = idx.files[cf]
            other = self if cf == sf.path else _JsFile(idx, csf, self.facts)
            holder = cls.parent if cls.parent is not None and cls.parent.type == "export_statement" else cls
            cdecs = [c for c in holder.children if c.type == "decorator"] + ([c for c in cls.children if c.type == "decorator"] if holder is not cls else [])
            prefix, class_mw = "", []
            for dname, dargs, dn in (self._swagger_decorator(csf, x) for x in cdecs):
                if dname == "prefix" and dargs and dargs[0].type == "string":
                    prefix = _str(csf, dargs[0]) or ""
                elif dname == "middlewaresAll" and dargs:
                    class_mw += _args(dargs[0]) if dargs[0].type == "array" else [dargs[0]]
            body = cls.child_by_field_name("body")
            pending = []
            for ch in (body.named_children if body is not None else ()):
                if ch.type == "decorator":
                    pending.append(ch); continue
                if ch.type != "method_definition":
                    pending = []; continue
                req, mw = None, []
                for dname, dargs, dn in (self._swagger_decorator(csf, x) for x in pending + [x for x in ch.children if x.type == "decorator"]):
                    if dname == "request" and len(dargs) >= 2 and dargs[0].type == "string" and dargs[1].type == "string":
                        req = ((_str(csf, dargs[0]) or "").lower(), _str(csf, dargs[1]) or "")
                    elif dname == "middlewares" and dargs:
                        mw += _args(dargs[0]) if dargs[0].type == "array" else [dargs[0]]
                pending = []
                if req is None or req[0] not in HTTP_VERBS:
                    continue
                path = re.sub(r"\{(\w+)\}", r":\1", join_path(prefix, req[1]) if (prefix or req[1]) else "/")
                path = path if path.startswith("/") else "/" + path
                if (req[0].upper(), path.rstrip("/") or "/") in explicit:
                    continue
                controls = [c for c in (other._control(x, csf.node_text(x), "route") for x in class_mw + mw
                                        if x.type in ("identifier", "member_expression", "call_expression")) if c]
                self.facts.add("entry_point", DET, evidence(csf, csf.line(ch), csf.end_line(ch), DET), file=cf, protocol="http",
                               method=req[0].upper() if req[0] != "all" else "ANY", path=path, router=owner,
                               **({"router_file": sf.path} if cf != sf.path else {}), route_controls=controls,
                               handler_span=(csf.line(ch), csf.end_line(ch)), library_mapped=True, **({"conditional": True} if _in_condition(n) else {}))

    @staticmethod
    def _swagger_decorator(sf, dec):
        """(original name, [argument nodes], node) of a koa-swagger-decorator decorator, else (None, [], node)."""
        e = dec.named_children[0] if dec.named_children else None
        if e is None or e.type != "call_expression":
            return None, [], dec
        callee = _txt(sf, e.child_by_field_name("function"))
        root, _, member = callee.partition(".")
        if sf.bindings.get(root) != "koa-swagger-decorator":
            return None, [], dec
        name = member if member and _import_original(sf, root) in ("*", "default") else (_import_original(sf, root) or root) if not member else None
        return name, _args(e.child_by_field_name("arguments")), dec

    def _export_is_fp(self, target):
        mod = _module(self.idx, target)
        d = _unwrap(mod.value("default")) if mod is not None else None
        if d is not None and d.type == "call_expression":
            ct = _txt(mod.sf, d.child_by_field_name("function"))
            return ct in ("fp", "fastifyPlugin") or mod.sf.bindings.get(ct) == "fastify-plugin"
        return False

    def _plugin_fn_key(self, ident):
        found, v = _scope_decl(self.sf, self.sf.node_text(ident), ident)
        v = _unwrap(v)
        if found and v is not None and v.type in FUNC_ALL:
            key = self._plugin_fns.get((v.start_byte, v.end_byte))
            return key[1] if key else None
        return None

    def _autoload(self, reg, owner, opts):
        """@fastify/autoload: every plugin file under `dir` is mounted at options.prefix plus its directory;
        with autoHooks, an autohooks file's hooks guard the plugins of its directory."""
        sf, idx, facts = self.sf, self.idx, self.facts
        pairs = _object_pairs(sf, opts) if opts is not None else {}
        d = pairs.get("dir")
        m = re.match(r"^(?:path\.)?(?:join|resolve)\(\s*(?:__dirname|import\.meta\.dirname|import\.meta\.url|dirname\([^)]*\))\s*,\s*['\"]([^'\"]+)['\"]\s*\)$", re.sub(r"\s+", "", sf.node_text(d))) if d is not None else None
        if not m:
            facts.add("unresolved", DET, self.ev(reg), file=sf.path, detail="@fastify/autoload directory is not static; the plugins it loads are not modelled")
            return
        base = os.path.normpath(os.path.join(os.path.dirname(sf.path), m.group(1))).replace(os.sep, "/").lstrip("./")
        prefix = ""
        o = pairs.get("options")
        if o is not None and o.type == "object":
            pv = _object_pairs(sf, o).get("prefix"); prefix = (_str(sf, pv) if pv is not None else "") or ""
        hooks = bool(pairs.get("autoHooks") is not None and sf.node_text(pairs["autoHooks"]) == "true")
        dir_prefix = not (pairs.get("dirNameRoutePrefix") is not None and sf.node_text(pairs["dirNameRoutePrefix"]) == "false")

        def auto_prefix(f):
            """A plugin file's exported `autoPrefix` is prepended to its routes."""
            am = re.search(r"(?:export\s+const\s+autoPrefix|(?:module\.)?exports\.autoPrefix)\s*=\s*['\"]([^'\"]*)['\"]", idx.files[f].text)
            return am.group(1) if am else ""
        files = sorted(f for f in idx.files if f.startswith(base + "/") and idx.files[f].lang in JS_LANGS and not idx.files[f].is_test)
        by_dir = {}
        for f in files:
            by_dir.setdefault(os.path.dirname(f), []).append(f)
        for dname, fs in sorted(by_dir.items()):
            rel = os.path.relpath(dname, base).replace(os.sep, "/")
            dprefix = join_path(prefix, "" if rel == "." or not dir_prefix else rel)
            hookf = next((f for f in fs if re.search(r"(^|/)autohooks\.(js|ts|mjs|cjs)$", f)), None) if hooks else None
            plugins = [f for f in fs if f != hookf and not re.search(r"(^|/)autohooks\.", f)]
            idxf = [f for f in plugins if re.search(r"/index\.(js|ts|mjs|cjs)$", f)]
            plugins = idxf or plugins
            if hookf:
                hsf = idx.files[hookf]
                facts.add("router_mount", DET, self.ev(reg), file=sf.path, parent=owner, prefix=dprefix, child_file=hookf, child_local=None, order=_pos(sf, reg))
                hparam = _plugin_param(hsf) or "fastify"
                for f in plugins:
                    facts.add("router_mount", DET, evidence(hsf, 1, 1, DET), file=hookf, parent=hparam, prefix=auto_prefix(f), child_file=f, child_local=None)
            else:
                for f in plugins:
                    facts.add("router_mount", DET, self.ev(reg), file=sf.path, parent=owner, prefix=join_path(dprefix, auto_prefix(f)), child_file=f, child_local=None, order=_pos(sf, reg))

    def _route_object(self, n, reg, owner, obj):
        """Fastify route({ method, url, preHandler, handler })."""
        sf, facts = self.sf, self.facts
        if any(v in ("@hapi/hapi", "hapi") for v in sf.bindings.values()):
            facts.add("unresolved", DET, self.ev(reg), file=sf.path, detail="hapi server.route() configuration is not modelled (paths, auth strategies and handlers)")
            return
        e = _obj_entries(sf, obj)
        mv, uv = e.get("method"), e.get("url") or e.get("path")
        methods = _static_strings(self.idx, sf, mv) if mv is not None else None
        paths = self._paths(uv) if uv is not None else None
        attrs = self._handler(e["handler"]) if "handler" in e else {}
        if not methods or not paths or not attrs:
            facts.add("unresolved", DET, self.ev(reg), file=sf.path, detail=f"route({{...}}) at {sf.path}:{sf.line(reg)} has a non-literal method, url or handler; it is not modelled")
            return
        if owner not in self._declared_routers:
            self._ensure_router(owner, reg)
        controls = []
        for k in ("onRequest", "preParsing", "preValidation", "preHandler"):
            if k in e and e[k].type != "method_definition":
                controls += self._hooks(e[k], "route")
        for meth in methods:
            for p in paths:
                facts.add("entry_point", DET, self.ev(sf.line(reg), sf.end_line(n)), file=sf.path, protocol="http", method=meth.upper(), path=p, router=owner,
                          route_controls=controls, order=_pos(sf, reg), no_rate_limit=bool(re.search(r"\brateLimit\s*:\s*false\b", sf.node_text(obj))), **attrs)

    def _routes(self, n, fn, ftxt, root, members, nargs):
        sf, facts = self.sf, self.facts
        if root is None or not members:
            return
        verb = members[-1]
        reg = fn.child_by_field_name("property") if fn.type == "member_expression" and fn.child_by_field_name("property") is not None else n
        # gRPC server registration
        if verb == "addService" and nargs:
            facts.add("entry_point", DET, self.ev(n), file=sf.path, protocol="grpc", method="grpc", path=grpc_service_name(sf.node_text(nargs[0]).replace(".service", "")), router="<grpc>", handler_scope="file")
            return
        if verb == "listen" and (root in self.app_locals or root in ("server", "httpServer", "app")) and self.has_server:
            facts.add("listener", DET, self.ev(n), file=sf.path, port=sf.node_text(nargs[0])[:40] if nargs else "?", tls=("https.createServer" in sf.text))
            return
        owner = self._owner_of(n, self._chain_owner(n, root))
        if verb == "swagger" and len(members) == 1 and root in self._swagger_routers():
            self._swagger_docs(n, reg, owner, nargs, root)
            return
        if verb in ("map", "mapDir") and len(members) == 1 and root in self._swagger_routers():
            self._swagger_map(n, reg, owner, root, verb, nargs)
            return
        # fastify.register(plugin, { prefix })
        if verb == "register" and nargs and (root in self.app_locals | self.router_locals or owner in self.router_locals
                                             or (len(members) == 1 and root in ("fastify", "app", "instance", "server") and (sf.bindings.get(sf.node_text(nargs[0])) or "").split(":")[0] in FASTIFY_PLUGINS.keys() | FASTIFY_PROVIDERS)):
            self._register(n, reg, root, owner, nargs)
            return
        if verb == "addHook" and len(nargs) >= 2 and _str(sf, nargs[0]) in ("onRequest", "preHandler", "preValidation", "preParsing"):
            if owner not in self._declared_routers:
                self._ensure_router(owner, reg)
            self._hooks(nargs[1], "router", router=owner, ordered=False)     # Fastify applies hooks at ready, whatever the order
            return
        if verb == "del" and self._is_routerish(owner) and nargs and nargs[0].type in ("string", "template_string"):
            verb = "delete"                                    # koa-router's alias (knex's .del() is a store write)
        if verb == "param" and len(nargs) == 2 and nargs[0].type == "string" and self._is_routerish(owner):
            self._route_hook(nargs[1], "param", router=owner, param=_str(sf, nargs[0]))   # router.param('slug', loader)
            return
        if verb not in HTTP_VERBS and verb not in ("use", "route"):
            return
        if not self._is_routerish(owner) and not self._is_routerish(root):
            return
        if not ({owner, root} & self._real_routers) and self._in_request_handler(n):
            return       # `api.post('/internal/x', ...)` inside a handler: an HTTP client call, not a route
        chained_route = None
        if verb in HTTP_VERBS and fn.type == "member_expression":
            obj = fn.child_by_field_name("object"); hops = 0
            while obj is not None and obj.type == "call_expression" and hops < 8 and not _txt(sf, obj.child_by_field_name("function")).endswith(".route"):
                f2 = obj.child_by_field_name("function")
                obj = f2.child_by_field_name("object") if f2 is not None and f2.type == "member_expression" else None
                hops += 1
            if obj is not None and obj.type == "call_expression" and _txt(sf, obj.child_by_field_name("function")).endswith(".route"):
                oa = _args(obj.child_by_field_name("arguments"))
                if oa and oa[0].type in ("string", "template_string"):
                    chained_route = _str(sf, oa[0])
        if verb == "use":
            self._use(n, reg, owner, nargs)
            return
        if verb == "route":
            if nargs and nargs[0].type == "object":
                self._route_object(n, reg, owner, nargs[0])
            return
        if chained_route is not None:
            paths, handlers = [chained_route], list(nargs)
        else:
            if not nargs:
                return
            paths, handlers = self._paths(nargs[0]), list(nargs[1:])
            if paths is None:
                if handlers and nargs[0].type not in ("object",) and (owner in self._real_routers or root in self._real_routers) and \
                        _unwrap(handlers[-1]) is not None and _unwrap(handlers[-1]).type in FUNC_NODES + ("identifier", "member_expression", "call_expression"):
                    facts.add("unresolved", DET, self.ev(reg), file=sf.path,
                              detail=f"{verb.upper()} route at {sf.path}:{sf.line(reg)} has a non-literal path ({sf.node_text(nargs[0])[:40]}); it is not modelled")
                return
            paths = [p for p in paths if p.startswith("/") or p in ("*", "")]
        if not paths or not handlers:
            return
        mids = []
        for a in handlers[:-1]:
            mids += _args(a) if a.type == "array" else [a]
        last = _unwrap(handlers[-1])
        if last is not None and last.type == "object":                   # fastify: get(path, { preHandler, handler })
            e = _obj_entries(sf, last)
            if "handler" in e:
                mids.append(last); last = e["handler"]
        # Express `.all('/api/*', requireAuth, loadUser)`: pass-through middleware for every route under the prefix
        if verb == "all" and all(self._wild(p) for p in paths) and all(self._is_middleware(a) for a in mids + [last]):
            for a in mids + [last]:
                for p in paths:
                    self._control(_unwrap(a), sf.node_text(a), "router", router=owner, path_prefix=self._unwild(p), order=_pos(sf, a))
            return
        controls = []
        for a in [x for x in mids if x.type == "object"]:          # fastify route options: { preHandler: [auth], onRequest: auth }
            for k, v in _obj_entries(sf, a).items():
                if k in ("preHandler", "onRequest", "preValidation") and v.type != "method_definition":
                    controls += self._hooks(v, "route")
        controls += [c for c in (self._control(a, sf.node_text(a), "route") for a in mids if a.type in ("identifier", "member_expression", "call_expression")) if c]
        attrs, guard_only = {}, False
        if last is not None and last.type == "call_expression":
            callee = _txt(sf, last.child_by_field_name("function"))
            has_fn = any(_unwrap(x) is not None and _unwrap(x).type in FUNC_NODES for x in _args(last.child_by_field_name("arguments")))
            if re.match(r"^passport\.(authenticate|authorize)$", callee):         # passport starts the OAuth or login exchange itself
                c = self._control(last, sf.node_text(last), "route")
                controls += [c] if c else []
                attrs = dict(handler_ref=callee)
            elif not has_fn and classify_control(callee) and verb != "options":
                c = self._control(last, sf.node_text(last), "route")          # guard-only registration: the handler is registered elsewhere
                if c:
                    controls.append(c)
                    guard_only = True
        if not attrs and not guard_only:
            attrs = self._handler(last)
        if not attrs and verb == "options" and last is not None and last.type == "call_expression":
            attrs = dict(handler_ref=_txt(sf, last.child_by_field_name("function")))   # app.options('*', cors()): preflight
        if not attrs and not guard_only:
            facts.add("unresolved", DET, self.ev(reg), file=sf.path, detail=f"{verb.upper()} {paths[0]} at {sf.path}:{sf.line(reg)}: the handler is not a function or reference; it is not modelled")
            return
        if guard_only:
            facts.add("unresolved", DET, self.ev(reg), file=sf.path, detail=f"{verb.upper()} {paths[0]} at {sf.path}:{sf.line(reg)} registers only middleware; its handler is registered elsewhere")
        if owner not in self._declared_routers:
            self._ensure_router(owner, reg)
        for p in paths:
            facts.add("entry_point", DET, self.ev(sf.line(reg), sf.end_line(n) if "handler_span" in attrs else None), file=sf.path, protocol="http",
                      method=verb.upper() if verb != "all" else "ANY", path=p, router=owner, route_controls=controls, order=_pos(sf, reg),
                      no_rate_limit=any(a.type == "object" and re.search(r"\brateLimit\s*:\s*false\b", sf.node_text(a)) for a in nargs), **attrs)

    def mount_tables_and_calls(self):
        """{ path: '/auth', route: authRoute } tables and routesFn(app) calls."""
        sf, facts, idx = self.sf, self.facts, self.idx
        for n in walk(sf.tree.root_node):
            if n.type == "object":
                kv = _object_pairs(sf, n)
                if "path" in kv and "route" in kv and kv["path"] is not None and kv["route"] is not None and kv["path"].type == "string" and kv["route"].type == "identifier":
                    target = self.resolve_local(sf.node_text(kv["route"]))
                    if target:
                        parent = sorted(self.router_locals | self.app_locals)[0] if (self.router_locals | self.app_locals) else "router"
                        cond = False
                        p = n.parent
                        while p is not None and p.type != "variable_declarator":
                            p = p.parent
                        table = sf.node_text(p.child_by_field_name("name")) if p is not None and p.child_by_field_name("name") is not None else None
                        if table:   # the table is conditional when its forEach sits inside an if
                            for c in self.calls:
                                if _txt(sf, c.child_by_field_name("function")) == f"{table}.forEach" and _in_condition(c):
                                    cond = True
                        facts.add("router_mount", DET, self.ev(n, sf.end_line(n)), file=sf.path, parent=parent, prefix=_str(sf, kv["path"]) or "", child_file=target, child_local=None, conditional=cond)
        for n in self.calls:
            fn = n.child_by_field_name("function"); args = n.child_by_field_name("arguments")
            if fn is None or args is None or not args.named_child_count:
                continue
            a0 = args.named_children[0]
            if a0.type != "identifier" or sf.node_text(a0) not in self.app_locals | self.router_locals:
                continue
            target = None
            if fn.type == "identifier":
                target = self.resolve_local(sf.node_text(fn))
                tf, tnode = _imported_value(idx, sf, sf.node_text(fn)) if target else (None, None)
                tnode = _unwrap(tnode)
                if tf and tnode is not None and tnode.type in FUNC_ALL and tf in idx.files and _typed_app_key(idx.files[tf], tnode):
                    # registerAdmin(admin): that function's own router is mounted on the router passed to it
                    facts.add("router_mount", DET, self.ev(n), file=sf.path, parent=sf.node_text(a0), prefix="", child_file=tf,
                              child_local=_typed_app_key(idx.files[tf], tnode), order=_pos(sf, n))
                    continue
            elif fn.type == "call_expression" and _txt(sf, fn.child_by_field_name("function")) == "require":
                ra = fn.child_by_field_name("arguments")
                spec = _str(sf, ra.named_children[0]) if ra is not None and ra.named_child_count else None
                target = idx.resolve(sf, spec) if spec else None
            if target and self._file_is_router(target):
                facts.add("router_mount", DET, self.ev(n), file=sf.path, parent=sf.node_text(a0), prefix="", child_file=target, child_local=None)

    # ------------------------------------------------------------------ schemas, secrets, weaknesses
    def _schemas(self, n, ftxt, nargs):
        sf = self.sf
        if ftxt in ("z.object", "Joi.object", "joi.object", "yup.object", "Joi.object().keys", "Yup.object") and nargs and nargs[0].type == "object":
            fields = _object_fields(sf, nargs[0])
            p = n.parent
            while p is not None and p.type not in ("variable_declarator", "pair", "program"):
                p = p.parent
            name = "schema"
            if p is not None and p.type == "variable_declarator" and p.child_by_field_name("name") is not None:
                name = sf.node_text(p.child_by_field_name("name"))
            elif p is not None and p.type == "pair":
                name = sf.node_text(p.child_by_field_name("key")).strip("'\"")
                gp = p.parent
                while gp is not None and gp.type not in ("variable_declarator", "program"):
                    gp = gp.parent
                if gp is not None and gp.type == "variable_declarator" and gp.child_by_field_name("name") is not None:
                    name = sf.node_text(gp.child_by_field_name("name")) + "." + name
            if fields:
                self.facts.add("schema", DET, self.ev(n, sf.end_line(n)), file=sf.path, name=name, fields=fields, schema_kind="validation")
        elif ftxt in ("body", "check", "param", "query") and nargs and nargs[0].type == "string" and "express-validator" in sf.bindings.values():
            self.facts.add("schema", DET, self.ev(n), file=sf.path, name="request fields", fields=[{"name": _str(sf, nargs[0]), "type": "string"}], schema_kind="request")
        elif nargs and nargs[0].type in ("string", "template_string"):
            hit = sql_schema(sf.node_text(nargs[0]))
            if hit:
                self.facts.add("schema", DET, self.ev(nargs[0], sf.end_line(nargs[0])), file=sf.path, name=hit[0], fields=[{"name": c, "type": "column"} for c in hit[1]], schema_kind="sql")

    def _request_fields(self):
        """req.body.email, const { email, password } = req.body, req.query.q -> one request schema per line."""
        sf = self.sf
        by_line = {}
        for n in walk(sf.tree.root_node):
            if n.type == "member_expression":
                t = _txt(sf, n)
                if re.match(r"^(req|request|ctx\.request)\.(body|query)\.\w+$", t):
                    by_line.setdefault(sf.line(n), set()).add(t.split(".")[-1])
            elif n.type == "variable_declarator":
                v = n.child_by_field_name("value"); nm = n.child_by_field_name("name")
                if v is not None and nm is not None and nm.type == "object_pattern" and re.match(r"^(req|request|ctx\.request)\.(body|query)$", _txt(sf, v)):
                    by_line.setdefault(sf.line(n), set()).update(sf.node_text(c) for c in walk(nm) if c.type == "shorthand_property_identifier_pattern")
        for line, fields in sorted(by_line.items()):
            if fields:
                self.facts.add("schema", DET, self.ev(line), file=sf.path, name="request fields", fields=[{"name": f, "type": "request"} for f in sorted(fields)], schema_kind="request")

    def _secrets_and_literals(self):
        sf, facts = self.sf, self.facts
        seen = set()
        for n in walk(sf.tree.root_node):
            if n.type == "member_expression" and sf.node_text(n).startswith("process.env.") and n.parent is not None and n.parent.type != "member_expression":
                name = sf.node_text(n).split("process.env.", 1)[1].split(".")[0].split("[")[0]
            elif n.type == "subscript_expression" and sf.node_text(n).startswith("process.env["):
                name = sf.node_text(n)[len("process.env["):].strip("]'\" ")
            elif n.type == "pair":
                t = sf.node_text(n)
                if _txt(sf, n).startswith("rejectUnauthorized:false"):
                    facts.add("weakness", DET, self.ev(n), file=sf.path, weakness_kind="tls_verification_disabled", name="rejectUnauthorized: false")
                m = SECRET_LITERAL_RX.match(t)
                if m and looks_like_secret_literal(m.group(3)) and not re.search(r"(regex|pattern|message|label|placeholder|description|type|name|field|header|key)$", m.group(1), re.I):
                    facts.add("weakness", DET, self.ev(n), file=sf.path, weakness_kind="plaintext_credentials", name=f"hard-coded {m.group(1)} literal")
                continue
            else:
                continue
            if is_secret_name(name) and name not in seen:
                seen.add(name)
                facts.add("config_value", DET, self.ev(n), file=sf.path, name=name, data_class="secret")

    # ------------------------------------------------------------------ stores
    def _decorations(self):
        """fastify.decorate('elastic', client) / decorate('indices', { A: 'name' }), repository-wide:
        ({decorated name: store technology}, {decorated name: {key: string}})."""
        idx = self.idx
        if getattr(idx, "_decorations", None) is None:
            stores, consts = {}, {}
            for tsf in sorted((f for f in idx.files.values() if f.lang in JS_LANGS and not f.is_test), key=lambda f: f.path):
                for m in re.finditer(r"\.decorate\(\s*['\"](\w+)['\"]\s*,\s*(\w+)\s*\)", tsf.text):
                    name, v = m.group(1), re.escape(m.group(2))
                    nm = re.search(r"\b(?:const|let|var)\s+" + v + r"\s*=\s*new\s+(\w+)\(", tsf.text)
                    if nm and tsf.bindings.get(nm.group(1)) in STORE_PKGS:
                        stores.setdefault(name, STORE_PKGS[tsf.bindings[nm.group(1)]])
                    om = re.search(r"\b(?:const|let|var)\s+" + v + r"\s*=\s*\{([^{}]*)\}", tsf.text)
                    if om:
                        kv = dict(re.findall(r"(\w+)\s*:\s*['\"]([^'\"]+)['\"]", om.group(1)))
                        if kv:
                            consts.setdefault(name, kv)
            idx._decorations = (stores, consts)
        return idx._decorations

    def _next_auth(self, n, fn_name, opt):
        """NextAuth(authOptions) runs the options' callbacks, providers and adapter; getServerSession(authOptions)
        runs the jwt and session callbacks."""
        sf, facts, idx = self.sf, self.facts, self.idx
        tf = idx.resolve(sf, sf.bindings[opt]) if opt in sf.bindings else sf.path
        tsf = idx.files.get(tf)
        if tsf is None:
            return
        names = ("jwt", "session") if fn_name == "getServerSession" else ("jwt", "session", "signIn", "redirect", "sendVerificationRequest", "authorize")
        for nm in names:
            if re.search(r"\b(?:async\s+)?" + nm + r"\s*\([^)]*\)\s*\{|\b" + nm + r"\s*:\s*(?:async\s*)?(?:\(|function\b)", tsf.text):
                facts.add("call_edge", DET, self.ev(n), file=sf.path, line=sf.line(n), target_file=tf, target_symbol=nm)
        if fn_name != "NextAuth":
            return
        if re.search(r"\bPrismaAdapter\(", tsf.text):       # the adapter keeps users, accounts and tokens (sessions unless JWT sessions)
            tables = prisma_tables(idx)
            jwt = re.search(r"strategy\s*:\s*['\"]jwt['\"]", tsf.text)
            for model in ("user", "account", "verificationtoken") + (() if jwt else ("session",)):
                if model in tables:
                    facts.add("store_access", DET, self.ev(n), file=sf.path, technology=self._sql_engine(tf), operation="write", logical_name=tables[model], method="PrismaAdapter", package="@next-auth/prisma-adapter")
        for local, spec in sorted(tsf.bindings.items()):
            pm = re.match(r"^next-auth/providers/(\w+)$", str(spec))
            host = {"github": "github.com", "google": "accounts.google.com", "facebook": "www.facebook.com", "twitter": "api.twitter.com", "discord": "discord.com", "gitlab": "gitlab.com",
                    "auth0": None, "okta": None, "azure-ad": "login.microsoftonline.com", "apple": "appleid.apple.com", "slack": "slack.com", "linkedin": "www.linkedin.com"} if pm else {}
            if pm and pm.group(1) in host and re.search(r"\b" + re.escape(local) + r"\(", tsf.text):
                facts.add("outbound_call", DET, self.ev(n), file=sf.path, protocol="https", operation="oauth", sdk_service=f"{pm.group(1).title()} identity provider", host=host[pm.group(1)], entity_kind="system", package=spec)

    def _decorated_fns(self):
        """fastify.decorate('authorize', authorize): decorated name -> [(file, function)], repository-wide."""
        idx = self.idx
        if getattr(idx, "decorated_fns", None) is None:
            idx.decorated_fns = {}
            for tsf in sorted((f for f in idx.files.values() if f.lang in JS_LANGS and not f.is_test), key=lambda f: f.path):
                for m in re.finditer(r"\.decorate\(\s*['\"](\w+)['\"]\s*,\s*([^\n]+?)\)\s*$", tsf.text, re.M):
                    for v in re.findall(r"[A-Za-z_$][\w$]*", m.group(2)):
                        if not re.search(r"mock", v, re.I) and re.search(r"\bfunction\s*\*?\s*" + re.escape(v) + r"\s*\(|\b(?:const|let|var)\s+" + re.escape(v) + r"\s*=\s*(?:async\s*)?(?:function\b|\([^)]*\)\s*=>|\w+\s*=>)", tsf.text):
                            idx.decorated_fns.setdefault(m.group(1), []).append((tsf.path, v))
        return idx.decorated_fns

    def _sequelize_assoc(self):
        """A.belongsToMany(B, { through: 'a_b' }) and friends, repository-wide: accessor stem -> (B's table, through
        table, engine). user.getRoles() then reads roles and the join table."""
        idx = self.idx
        if getattr(idx, "_seq_assoc", None) is None:
            idx._seq_assoc = {}
            for tsf in sorted((f for f in idx.files.values() if f.lang in JS_LANGS and not f.is_test), key=lambda f: f.path):
                if "sequelize" not in tsf.text.lower():
                    continue
                for m in re.finditer(r"([\w.]+)\.(belongsToMany|hasMany|hasOne|belongsTo)\(\s*([\w.]+)\s*(?:,\s*\{([^}]*)\})?", tsf.text):
                    ref, opts = m.group(3), m.group(4) or ""
                    if "." in ref:
                        agg = self._aggregated_model(tsf.path, ref.split(".")[-1])
                    else:
                        dm = re.search(r"\b" + re.escape(ref) + r"\s*=\s*[\w.]+\.define\(\s*['\"](\w+)['\"]", tsf.text)
                        agg = (dm.group(1), self._sql_engine(tsf.path)) if dm else None
                    if not agg:
                        continue
                    am = re.search(r"\bas\s*:\s*['\"](\w+)['\"]", opts)
                    th = re.search(r"\bthrough\s*:\s*['\"](\w+)['\"]", opts)
                    stem = (am.group(1) if am else ref.split(".")[-1]).lower()
                    stem = stem[:-1] if stem.endswith("s") and not stem.endswith("ss") else stem
                    idx._seq_assoc.setdefault(stem, (agg[0], th.group(1) if th else None, agg[1]))
        return idx._seq_assoc

    def _stores(self, n, fn, ftxt, root, members, nargs):
        sf = self.sf
        # a model handed out by a DI container under a name: @Inject('userModel') private userModel; Container.get('userModel')
        if root is not None and members and re.search(r"['\"](?:typedi|tsyringe|inversify|awilix)['\"]", sf.text):
            alias = members[0] if root == "this" and len(members) >= 2 else root
            am = re.fullmatch(r"(\w+?)Models?", alias, re.I)
            if am and alias not in self.model_locals and alias not in self.store_locals:
                if not hasattr(self.idx, "_orm_model_names"):
                    self.idx._orm_model_names = {}
                    for f in sorted(self.idx.files.values(), key=lambda f: f.path):
                        if f.lang not in JS_LANGS:
                            continue
                        # the technology is the ODM the defining file uses; a model() call of anything else is not guessed
                        tech_ = _odm_of(self.idx, f)
                        if not tech_:
                            continue
                        for mm in re.finditer(r"\bmodel(?:<[^>]*>)?\(\s*['\"](\w+)['\"]", f.text):
                            self.idx._orm_model_names.setdefault(mm.group(1).lower(), (mm.group(1), tech_))
                hit_ = self.idx._orm_model_names.get(am.group(1).lower())
                if hit_:
                    self.model_locals[alias] = hit_
            if root == "this" and len(members) >= 2 and members[0] in self.model_locals:
                root, members = members[0], members[1:]
        if root is None or root in ("this",):
            return
        am = re.match(r"^(get|set|add|remove|has|count|create)([A-Z]\w*)$", members[-1]) if members else None
        if am and len(members) == 1:
            stem = am.group(2).lower()
            stem = stem[:-1] if stem.endswith("s") and not stem.endswith("ss") else stem
            hit = self._sequelize_assoc().get(stem)
            if hit:
                read = am.group(1) in ("get", "has", "count")
                self.facts.add("store_access", DET, self.ev(n), file=sf.path, technology=hit[2], operation="read" if read or am.group(1) != "create" else "write", logical_name=hit[0], method=members[-1])
                if hit[1]:
                    self.facts.add("store_access", DET, self.ev(n), file=sf.path, technology=hit[2], operation="read" if read else "write", logical_name=hit[1], method=members[-1])
                return
        args = n.child_by_field_name("arguments")
        if args is not None and args.type == "template_string":
            self._tagged_sql(n, ftxt, root, members, args)
            return
        if root in self.store_locals and self.store_pkg.get(root) == "knex" or (root == "knex" and self.store_pkg.get(root) == "knex"):
            self._knex_chain(n, root)
            return
        if not members:
            return
        is_prisma = root == "prisma" or (root in sf.bindings and sf.bindings[root].lower().endswith("prisma")) or self.store_locals.get(root) == "sql" and len(members) >= 2 and "@prisma/client" in " ".join(self.idx.files[self.resolve_local(root)].bindings.values() if self.resolve_local(root) else sf.bindings.values())
        if len(members) == 1 and members[0] in INSTANCE_WRITES and root not in self.model_locals and root not in self.store_locals:
            found, v = _scope_value(sf, root, n)          # a model instance: typed by its own declaration, not by name
            m = _model_value(self.idx, sf, v, self.model_locals) if found and v is not None else None
            if m:
                self.facts.add("store_access", DET, self.ev(n), file=sf.path, technology=m[1], operation="write", logical_name=m[0], method=members[0])
                return
            if found:
                if not self._typeorm(n, root, members, nargs):
                    self._code_call(n, root, members, v)
                return
        if members[-1] in ("exec", "then", "catch", "lean", "toArray") and "(" in ftxt:
            return   # the access is the call this one is chained on
        if root in ("getRepository", "getManager", "getConnection", "getMongoRepository") or "createQueryBuilder" in ftxt or any(m in REPO_FACTORIES for m in members[:-1]):
            return   # TypeORM: the ORM detector records the access with its entity
        if self._typeorm(n, root, members, nargs):
            return
        if len(members) == 1 and root not in self.store_locals and root not in self.model_locals:
            found, v = _scope_decl(sf, root, n)
            if found and self._code_call(n, root, members, v):
                return
        known = root in self.store_locals or root in self.model_locals or is_prisma
        generic = root in ("db", "pool", "client", "knex", "redis", "redisClient", "cache", "sequelize", "connection", "conn", "collection") and (self.store_locals or self.model_locals or any(v in STORE_PKGS for v in sf.bindings.values()))
        if not (known or generic):
            return
        op = members[-1]
        if not (op in READ_OPS or op in WRITE_OPS):
            return
        operation = "read" if op in READ_OPS and op not in WRITE_OPS else "write"
        tech = self.store_locals.get(root) or (self.model_locals[root][1] if root in self.model_locals else None)
        logical = None
        sql = self._sql_argument(nargs)
        if root in self.model_locals:
            logical = self.model_locals[root][0]
        elif op == "send" and nargs and self._aws_command(nargs[0]):
            cname = self._aws_command(nargs[0])            # AWS SDK v3: client.send(new GetObjectCommand(...))
            operation = "read" if cname.startswith(AWS_READ_VERBS) else "write"
            op = cname[:-len("Command")] if cname.endswith("Command") else cname
        elif sql is not None and (op in ("query", "run", "exec", "execute", "all", "get", "raw", "unsafe", "$queryRawUnsafe", "$executeRawUnsafe", "$queryRaw", "$executeRaw") or is_prisma):
            operation = sql_operation(sql); logical = sql_table(sql)
            if is_prisma:
                tech = "sql"
        elif is_prisma:
            logical = prisma_tables(self.idx).get(members[0].lower(), members[0]) if len(members) >= 2 else None
            tech = "sql"
        elif tech == "redis" and nargs and nargs[0].type in ("string", "template_string"):
            key = _str(sf, nargs[0]) or ""
            logical = (re.split(r"[:$]", key)[0] + ":*") if re.split(r"[:$]", key)[0] and re.search(r"[:$]", key) else None
        elif tech == "elasticsearch" and nargs and nargs[0].type == "object":
            im = re.search(r"\bindex\s*:\s*(?:['\"`]([\w.*-]+)['\"`]|(\w+)\.(\w+))", sf.node_text(nargs[0]))
            if im:
                logical = im.group(1) or self._decorations()[1].get(im.group(2), {}).get(im.group(3))
        elif "collection" in members and fn.type == "member_expression":
            m = re.search(r"\.collection\(\s*['\"](\w+)['\"]", ftxt)
            if m:
                logical = m.group(1); tech = "mongodb"
        if logical is None and root not in self.model_locals and (root in self.code_locals or (len(members) == 1 and root in sf.bindings and fn.type == "member_expression" and
                                                                   (_fn_target(self.idx, sf, fn) or (None,))[0] not in (None, sf))):
            return       # a call into a project module (service, repository, controller): its own accesses name the store
        if not tech:
            techs = sorted({STORE_PKGS[v] for v in sf.bindings.values() if v in STORE_PKGS} - {"unknown"})
            tech = techs[0] if len(techs) == 1 else "unknown"
        if tech == "unknown" and root in ("knex", "sequelize", "db", "pool", "connection", "conn"):
            tech = "sql"
        self.facts.add("store_access", DET, self.ev(n), file=sf.path, technology=tech, operation=operation, logical_name=logical, method=op)

    def _code_call(self, n, root, members, v):
        """`const c = new ItemController(); c.create(req, res)` with ItemController a project class: a call
        into project code. The call is linked to the method (call_edge) and is not a store access."""
        v = _unwrap(v)
        if v is None or v.type != "new_expression":
            return False
        c = v.child_by_field_name("constructor")
        cname = self.sf.node_text(c) if c is not None else ""
        if cname not in self.code_classes:
            return False
        f, cls = self.code_classes[cname]
        f, cls = _class_method(self.idx, f, cls, members[-1]) or (f, cls)
        line = self.sf.line(n)
        self.facts.add("call_edge", DET, self.ev(n), file=self.sf.path, line=line, target_file=f, target_symbol=f"{cls}.{members[-1]}")
        return True

    def _sql_argument(self, nargs):
        """SQL text of a query call: a string or template first argument, or the `text` (pg) / `sql` (mysql2)
        member of an object first argument."""
        sf = self.sf
        if not nargs:
            return None
        a0 = _unwrap(nargs[0])
        if a0 is not None and a0.type == "object":
            e = _obj_entries(sf, a0)
            a0 = e.get("text") or e.get("sql")
        if a0 is None or a0.type not in ("string", "template_string"):
            return None
        t = sf.node_text(a0)
        return t if re.search(r"\b(SELECT|INSERT|UPDATE|DELETE|CREATE)\b", t, re.I) else None

    def _tagged_sql(self, n, ftxt, root, members, tmpl):
        """prisma.$queryRaw`SELECT ... FROM t`, Prisma.sql`...`, postgres.js sql`...`."""
        sf = self.sf
        text = sf.node_text(tmpl)
        if not re.search(r"\b(SELECT|INSERT|UPDATE|DELETE)\b", text, re.I):
            return
        prisma_tag = members and members[-1] in ("$queryRaw", "$executeRaw", "$queryRawUnsafe", "$executeRawUnsafe")
        if prisma_tag or ftxt == "Prisma.sql":
            tech = "sql"
        elif not members and self.store_locals.get(root) in ("postgres", "mysql", "sqlite", "mssql", "sql"):
            tech = self.store_locals[root]
        else:
            return
        self.facts.add("store_access", DET, self.ev(n), file=sf.path, technology=tech, operation=sql_operation(text), logical_name=sql_table(text), method=members[-1] if members else root)

    def _knex_chain(self, n, root):
        """One store access per knex query chain: the table from knex('t') or .from/.into/.table('t'), write when
        any link writes."""
        sf = self.sf
        outer = n
        while outer.parent is not None and outer.parent.type == "member_expression" and outer.parent.parent is not None and \
                outer.parent.parent.type == "call_expression" and _same(outer.parent.parent.child_by_field_name("function"), outer.parent):
            outer = outer.parent.parent
        key = (outer.start_byte, outer.end_byte)
        if key in self._chains_done:
            return
        self._chains_done.add(key)
        links, head_args, node = [], None, outer
        while node is not None and node.type == "call_expression":
            f = node.child_by_field_name("function")
            if f is not None and f.type == "member_expression":
                links.append((sf.node_text(f.child_by_field_name("property")), _args(node.child_by_field_name("arguments"))))
                node = _unwrap(f.child_by_field_name("object"))
            else:
                head_args = _args(node.child_by_field_name("arguments"))
                break
        links.reverse()
        names = [nm for nm, _a in links]
        if any(nm in ("schema", "transaction", "destroy", "migrate", "seed", "fn", "ref") for nm in names[:1]):
            return
        table = None
        if head_args and head_args[0].type == "string":
            table = (_str(sf, head_args[0]) or "").split()[0] or None
        for nm, a in links:
            if table is None and nm in ("from", "into", "table") and a and a[0].type == "string":
                table = (_str(sf, a[0]) or "").split()[0] or None
        tech = self.store_locals.get(root, "sql")
        if names and names[0] == "raw":
            sql = self._sql_argument(links[0][1])
            if sql:
                self.facts.add("store_access", DET, self.ev(n), file=sf.path, technology=tech, operation=sql_operation(sql), logical_name=sql_table(sql), method="raw")
            return
        if table is None and not any(nm in KNEX_LINKS for nm in names):
            return
        if not names and head_args is None:
            return
        operation = "write" if any(nm in KNEX_WRITES for nm in names) else "read"
        if root in self.knex_queries and table is None and head_args is None and operation == "write":
            qm = re.search(r"\b" + re.escape(root) + r"\s*=\s*[\w.$]+\(\s*['\"](\w+)['\"]", sf.text)    # const q = db('articles'); q.del()
            table = qm.group(1) if qm else None
        if not (root in self.knex_queries and table is None and head_args is None):   # a query variable extended later: only its joins are new
            self.facts.add("store_access", DET, self.ev(outer), file=sf.path, technology=tech, operation=operation, logical_name=table, method=names[-1] if names else "select")
        for nm, a in links:                       # joined tables are read by the same query
            if re.fullmatch(r"(inner|left|right|full|leftOuter|rightOuter|fullOuter|cross)?[jJ]oin", nm) and a and a[0].type == "string":
                jt = (_str(sf, a[0]) or "").split()[0]
                if jt and jt != table:
                    self.facts.add("store_access", DET, self.ev(outer), file=sf.path, technology=tech, operation="read", logical_name=jt, method=nm)

    def _typeorm(self, n, root, members, nargs):
        """TypeORM outside Nest classes: `const repo = ds.getRepository(Photo); repo.find()` (scope-aware) and
        `ds.manager.delete(Photo, id)`."""
        sf = self.sf
        op = members[-1]
        if not (op in READ_OPS or op in WRITE_OPS or op in ("findOneBy", "findBy", "findAndCount", "softDelete", "increment", "decrement")):
            return False
        ent = None
        if len(members) == 1 and root not in self.model_locals:
            found, v = _scope_decl(sf, root, n)
            v = _unwrap(v)
            if not found or v is None or v.type != "call_expression":
                return False
            f = v.child_by_field_name("function")
            last = sf.node_text(f.child_by_field_name("property")) if f is not None and f.type == "member_expression" else sf.node_text(f)
            if last not in REPO_FACTORIES:
                return False
            a = _args(v.child_by_field_name("arguments"))
            ent = sf.node_text(a[0]) if a and a[0].type == "identifier" else None
            if ent is None:
                return False
        elif len(members) == 2 and members[0] == "manager" and (root in self.store_locals or "typeorm" in sf.bindings.values()):
            ent = sf.node_text(nargs[0]) if nargs and nargs[0].type == "identifier" and sf.node_text(nargs[0])[:1].isupper() else None
            if ent is None:
                return False
        else:
            return False
        from .nest import typeorm_model
        tech, entities = typeorm_model(self.idx)
        logical = (entities.get(ent) or re.sub(r"(Entity|Model)$", "", ent)) if ent else None
        operation = "read" if op in READ_OPS and op not in WRITE_OPS or op in ("findOneBy", "findBy", "findAndCount") else "write"
        self.facts.add("store_access", DET, self.ev(n), file=sf.path, technology=tech, operation=operation, logical_name=logical, method=op)
        return True

    def _aws_command(self, node):
        """Constructor name of `new XCommand(...)` (or of a local holding one) passed to an AWS SDK v3 send()."""
        sf = self.sf
        v = _unwrap(node)
        if v is not None and v.type == "identifier":
            found, d = _scope_decl(sf, sf.node_text(v), v)
            v = _unwrap(d) if found else None
        if v is not None and v.type == "new_expression":
            c = v.child_by_field_name("constructor")
            name = sf.node_text(c).split(".")[-1] if c is not None else ""
            return name if name.endswith("Command") else None
        return None

    # ------------------------------------------------------------------ outbound
    def _url_from_callers(self, n, a0):
        """fetch(options.url) inside `const request = (options) => ...`: the URL each caller in this file
        passes as `request({ url: BASE + '/x' })`. Returned when every caller names the same host."""
        sf = self.sf
        m = re.match(r"\s*(\w+)\s*\.\s*(url|uri|href)\s*$", sf.node_text(a0))
        if not m:
            return None
        fn = n.parent
        while fn is not None and fn.type not in ("arrow_function", "function_declaration", "function_expression", "function", "method_definition"):
            fn = fn.parent
        if fn is None:
            return None
        params = fn.child_by_field_name("parameters") or fn.child_by_field_name("parameter")
        if params is None or not re.search(r"(?<![\w.])" + re.escape(m.group(1)) + r"\b", sf.node_text(params)):
            return None
        nm = fn.child_by_field_name("name")
        if nm is None and fn.parent is not None and fn.parent.type == "variable_declarator":
            nm = fn.parent.child_by_field_name("name")
        if nm is None:
            return None
        fname, urls = sf.node_text(nm), []
        # the callers: this file's, plus (for an exported helper) those of every file importing it, by any local name
        callers = [(sf, {fname}, set())]
        mod = _module(self.idx, sf.path)
        if mod is not None and any(_same(_unwrap(mod.value(k)), fn) for k in list(mod.exports)):
            for osf in self.idx.files.values():
                if osf is sf or osf.lang not in JS_LANGS or not osf.bindings:
                    continue
                direct, ns = set(), set()
                for local, spec in osf.bindings.items():
                    # by what the import stands for, so that re-exports through barrels (lib/index.js) count
                    tgt = self.idx.resolve(osf, spec)
                    if not tgt or tgt not in self.idx.files:
                        continue
                    f, v = _imported_value(self.idx, osf, local)
                    if f == sf.path and _same(_unwrap(v), fn):
                        direct.add(local)
                    elif re.search(r"\b" + re.escape(local) + r"\s*\.\s*" + re.escape(fname) + r"\b", osf.text):
                        f2, v2 = _imported_value(self.idx, osf, local, member=fname)
                        if tgt == sf.path or (f2 == sf.path and _same(_unwrap(v2), fn)):
                            ns.add(local)
                if direct or ns:
                    callers.append((osf, direct, ns))
        for csf, direct, ns in callers:
            for c in walk(csf.tree.root_node):
                if c.type != "call_expression":
                    continue
                ctext = re.sub(r"\s+", "", csf.node_text(c.child_by_field_name("function") or c))
                if ctext not in direct and not (ctext.partition(".")[2] == fname and ctext.partition(".")[0] in ns):
                    continue
                args = c.child_by_field_name("arguments")
                a = _unwrap(args.named_children[0]) if args is not None and args.named_children else None
                if a is None or a.type != "object":
                    return None
                e = _obj_entries(csf, a)
                u = _url_text(self.idx, csf, e[m.group(2)]) if m.group(2) in e else None
                if u is None:
                    return None
                urls.append(u)
        hosts = {host_of_url(u)[0] or _env_host(u) for u in urls}
        return urls[0] if urls and len(hosts) == 1 and None not in hosts else None

    def _outbound(self, n, ftxt, root, members, nargs):
        sf, facts = self.sf, self.facts
        if root is None:
            return
        # gRPC clients: new proto.Service(addr, credentials)
        is_fetch = ftxt in ("fetch", "window.fetch", "globalThis.fetch")
        http_method = (not members) or members[-1] in ("get", "post", "put", "patch", "delete", "head", "options", "request", "fetch", "paginate", "stream")
        if (root in self.client_locals and http_method) or is_fetch or ftxt in ("http.request", "https.request", "http.get", "https.get"):
            a0 = nargs[0] if nargs else None
            if a0 is None:
                return
            idx = self.idx
            if is_fetch and re.match(r"\s*new\s+URL\([^)]*\bimport\.meta\.url\s*\)", sf.node_text(a0)):
                return   # fetch(new URL('./font.ttf', import.meta.url)): a file bundled with the module, not a remote call
            url = _url_text(idx, sf, a0) if _unwrap(a0) is None or _unwrap(a0).type != "object" else None
            if url is None or not (host_of_url(url)[0] or _env_host(url)):
                via = self._url_from_callers(n, a0)
                url = via if via is not None else url
            if url is None and _unwrap(a0) is not None and _unwrap(a0).type == "object":
                e = _obj_entries(sf, _unwrap(a0))
                for k in ("url", "uri", "baseURL", "hostname", "host"):
                    if k in e:
                        url = _url_text(idx, sf, e[k])
                        if url is not None:
                            break
            host, scheme = host_of_url(url)
            if url and not host:
                env = _env_host(url)
                if env:
                    host = env
                else:
                    m = re.search(r"https?://[A-Za-z0-9.-]+[^'\"`\s]*", url)       # a literal host after a leading substitution
                    if m and not url.startswith(("http:", "https:")) and not re.match(r"^\$\{[^}]*\}", url):
                        host, scheme = host_of_url(m.group(0))
            base = self.base_url_of.get(root)
            if not host and base and (url is None or not re.match(r"^\s*(\$\{|https?:)", url)):
                host, scheme = base                  # a path relative to the instance's baseURL
            if not host and url is not None and (url.startswith("/") or not re.match(r"^\s*(\$\{|https?:)", url)):
                return   # relative URL: a same-origin call, not an outbound dependency
            if not host:
                host = "variable:" + (url if url is not None else sf.node_text(a0))[:40]
            resolved = not host.startswith(("env:", "variable:"))
            facts.add("outbound_call", DET, self.ev(n), file=sf.path, protocol=(scheme or "https") if resolved else "unknown", operation=members[-1] if members else "request",
                      sdk_service=None, host=host, entity_kind="system", package=self.client_pkg.get(root) or sf.bindings.get(root) or ("fetch" if is_fetch else "http"))
            if scheme == "http" and resolved and not is_local(host):
                facts.add("weakness", DET, self.ev(n), file=sf.path, weakness_kind="unencrypted_transport", name=f"plain http:// to {host}")
            return
        if root == "this" and len(members) >= 2 and root not in self.sdk_locals:
            pkg = self._sdk_field(n, members[0])       # this.google.verifyIdToken(): a class field holding an SDK client
            if pkg:
                name, host, kind = SDK_PKGS[pkg]
                op = ".".join(members[1:])
                if op in OFFLINE_SDK_OPS.get(pkg, ()):
                    self.offline_sdk.setdefault(pkg, set()).add("this." + members[0])
                elif op not in LOCAL_SDK_OPS.get(pkg, ()):
                    facts.add("outbound_call", DET, self.ev(n), file=sf.path, protocol="smtp" if "SMTP" in name else "https", operation=op[:60], sdk_service=name, host=host, entity_kind=kind, package=pkg)
                return
        if root in self.sdk_locals and members:
            op = ".".join(members)
            if op in OFFLINE_SDK_OPS.get(self.sdk_locals[root], ()):
                self.offline_sdk.setdefault(self.sdk_locals[root], set()).add(root)
                return
            if op in LOCAL_SDK_OPS.get(self.sdk_locals[root], ()):      # verified locally (webhook signature), not a call to the provider
                facts.add("control", DET, self.ev(n), file=sf.path, control_kind="signing", name=f"{self.sdk_locals[root]}:{op}"[:60], scope="handler", handler_file=sf.path)
                # a signature check that throws on a bad signature rejects unsigned callers: it authenticates the sender,
                # unless a catch swallows the failure and carries on
                if self.sdk_locals[root] != "@octokit/webhooks" or op == "verifyAndReceive":
                    if not _swallowed(sf, n):
                        facts.add("control", DET, self.ev(n), file=sf.path, control_kind="authn", name=f"signature:{self.sdk_locals[root]}:{op}"[:60], scope="handler", handler_file=sf.path,
                                  **({"conditional": True} if _secret_condition(sf, n) else {}))
                return
            name, host, kind = SDK_PKGS[self.sdk_locals[root]]
            facts.add("outbound_call", DET, self.ev(n), file=sf.path, protocol="smtp" if "SMTP" in name else "https", operation=".".join(members)[:60], sdk_service=name, host=host, entity_kind=kind, package=self.sdk_locals[root])
            return
        if members and members[-1] == "sendMail":
            facts.add("outbound_call", DET, self.ev(n), file=sf.path, protocol="smtp", operation="sendMail", sdk_service="SMTP mail relay", host=None, entity_kind="system", package="nodemailer")
            return
        if ftxt in ("jwt.sign", "jwt.verify") and len(nargs) >= 2 and nargs[1].type == "string" and looks_like_secret_literal(sf.node_text(nargs[1])):
            facts.add("weakness", DET, self.ev(n), file=sf.path, weakness_kind="plaintext_credentials", name="JWT secret is a string literal")

    def _sdk_field(self, node, field):
        """The SDK package of the client a class field holds: its declared type, or the `new X(...)` it is
        initialised with (in the declaration or the constructor), X imported from an SDK package; else None."""
        sf = self.sf
        cls = node.parent
        while cls is not None and cls.type not in ("class_declaration", "abstract_class_declaration", "class"):
            cls = cls.parent
        body = cls.child_by_field_name("body") if cls is not None else None
        if body is None:
            return None
        names = []
        for c in body.named_children:
            if c.type in ("public_field_definition", "field_definition"):
                nm = c.child_by_field_name("name") or c.child_by_field_name("property")
                ty = c.child_by_field_name("type")
                if nm is not None and sf.node_text(nm) == field and ty is not None:
                    names.append(re.sub(r"^:\s*", "", sf.node_text(ty)).split("<")[0].split(".")[0].strip())
        v = _unwrap(_this_field_value(sf, node, field))
        if v is not None and v.type == "new_expression" and v.child_by_field_name("constructor") is not None:
            names.append(sf.node_text(v.child_by_field_name("constructor")).split(".")[0])
        for nm in names:
            pkg = sf.bindings.get(nm)
            if pkg and SDK_PKGS.get(pkg):
                return pkg
        return None

    def _passport_strategies(self):
        """passport.use([name,] new XStrategy(options, verify)): which login strategy name maps to which identity
        provider and verify callback, so an OAuth callback route can be linked to the code the strategy runs."""
        sf = self.sf
        if not any(str(b).startswith("passport") for b in sf.bindings.values()):
            return
        cands, used = [], set()
        for n in self.calls:
            if _txt(sf, n.child_by_field_name("function")) != "passport.use":
                continue
            a = _args(n.child_by_field_name("arguments"))
            if not a:
                continue
            name = _str(sf, a[0]) if len(a) > 1 and a[0].type == "string" else None
            v = _unwrap(a[-1])
            if v is not None and v.type == "identifier":
                found, d = _scope_decl(sf, sf.node_text(v), v)
                v = _unwrap(d) if found else None
            if v is None or v.type != "new_expression":
                continue
            cands.append((n, name, v)); used.add(v.start_byte)
        for v in walk(sf.tree.root_node):       # a strategy built in one module and registered in another: its default name
            if v.type == "new_expression" and v.start_byte not in used and v.child_by_field_name("constructor") is not None \
                    and IDP_RX.match(sf.bindings.get(sf.node_text(v.child_by_field_name("constructor")).split(".")[0], "") or ""):
                cands.append((v, None, v))
        for n, name, v in cands:
            ctor = sf.node_text(v.child_by_field_name("constructor"))
            pkg = sf.bindings.get(ctor.split(".")[0], "")
            ca = _args(v.child_by_field_name("arguments"))
            opts = _obj_entries(sf, ca[0]) if ca and ca[0].type == "object" else {}
            hosts = [host_of_url(_str(sf, opts[k]) or "")[0] for k in ("tokenURL", "accessTokenURL", "authorizationURL", "userProfileURL") if k in opts]
            hosts = [h for h in hosts if h]
            strategy = name or _strategy_name(pkg)
            if not strategy:
                continue
            attrs = dict(file=sf.path, strategy=strategy, provider=_provider_name(pkg, hosts), package=pkg or None)
            verify = _unwrap(ca[-1]) if ca else None
            hit = _fn_target(self.idx, sf, verify) if verify is not None and verify.type != "object" else None
            if hit and hit[0] is sf:
                attrs["verify_span"] = [sf.line(hit[1]), sf.end_line(hit[1])]
            if hosts:
                attrs["token_host"] = hosts[0]
            self.facts.add("auth_strategy", DET, self.ev(n), **attrs)

    WS_LIFECYCLE = ("disconnect", "disconnecting", "error", "close", "connect_error", "open", "ping", "pong", "connection", "connect", "message_error")

    def _consumer_ep(self, node, proto, method, path, handler, where):
        attrs = self._handler(handler) if handler is not None else {}
        if not attrs:
            self.facts.add("unresolved", DET, self.ev(node), file=self.sf.path, detail=f"{where} at {self.sf.path}:{self.sf.line(node)}: the handler is not a function or reference; it is not modelled")
            return
        self.facts.add("entry_point", DET, self.ev(node, self.sf.end_line(node) if "handler_span" in attrs else None), file=self.sf.path, protocol=proto, method=method,
                       path=path, router="<consumers>", route_controls=[], **attrs)

    def _consumers(self):
        """Message, queue and WebSocket consumers: bull/bee-queue queue.process(), bullmq new Worker(),
        kafkajs consumer.run({ eachMessage }), amqplib channel.consume(), socket.io / ws socket.on(event)."""
        sf, idx = self.sf, self.idx
        pk = set(sf.bindings.values())
        if not pk & {"bull", "bee-queue", "bullmq", "kafkajs", "amqplib", "amqp-connection-manager", "rascal", "socket.io", "ws"}:
            return
        kafka_topics = {}
        for n in self.calls:
            f = n.child_by_field_name("function")
            if f is not None and f.type == "member_expression" and sf.node_text(f.child_by_field_name("property")) == "subscribe" and "kafkajs" in pk:
                a = _args(n.child_by_field_name("arguments"))
                if a and a[0].type == "object":
                    e = _obj_entries(sf, a[0])
                    v = e.get("topic") or e.get("topics")
                    vals = _static_strings(idx, sf, v) if v is not None else None
                    if vals:
                        kafka_topics.setdefault(sf.node_text(f.child_by_field_name("object")), []).extend(vals)
        for n in walk(sf.tree.root_node):
            if n.type == "new_expression" and "bullmq" in pk:
                c = n.child_by_field_name("constructor")
                if c is not None and sf.node_text(c) in sf.bindings and sf.bindings[sf.node_text(c)] == "bullmq" and sf.node_text(c) == "Worker":
                    a = _args(n.child_by_field_name("arguments"))
                    q = _static_strings(idx, sf, a[0]) if a else None
                    self._consumer_ep(n, "redis", "CONSUME", (q or ["?"])[0], a[1] if len(a) > 1 else None, "bullmq Worker")
                continue
            if n.type != "call_expression":
                continue
            f = n.child_by_field_name("function")
            if f is None or f.type != "member_expression":
                continue
            obj, prop = _unwrap(f.child_by_field_name("object")), sf.node_text(f.child_by_field_name("property"))
            a = _args(n.child_by_field_name("arguments"))
            otxt = sf.node_text(obj) if obj is not None else ""
            if prop == "process" and otxt != "process" and pk & {"bull", "bee-queue"} and a and obj is not None and obj.type == "identifier":
                found, v = _scope_decl(sf, otxt, obj)
                v = _unwrap(v)
                ctor = v.child_by_field_name("constructor") if v is not None and v.type == "new_expression" else (v.child_by_field_name("function") if v is not None and v.type == "call_expression" else None)
                if ctor is None or sf.bindings.get(sf.node_text(ctor)) not in ("bull", "bee-queue"):
                    continue
                qa = _args(v.child_by_field_name("arguments"))
                q = (_static_strings(idx, sf, qa[0]) if qa else None) or [otxt]
                job = _str(sf, a[0]) if len(a) > 1 and a[0].type == "string" else None
                handler = a[-1]
                if handler.type == "string":
                    self.facts.add("unresolved", DET, self.ev(n), file=sf.path, detail=f"queue '{q[0]}' is processed by a sandboxed file ({_str(sf, handler)}); its handler is not modelled")
                    continue
                self._consumer_ep(n, "redis", "CONSUME", f"{q[0]}:{job}" if job else q[0], handler, f"{otxt}.process")
            elif prop == "run" and "kafkajs" in pk and a and a[0].type == "object":
                e = _obj_entries(sf, a[0])
                h = e.get("eachMessage") or e.get("eachBatch")
                if h is None:
                    continue
                for t in sorted(set(kafka_topics.get(otxt, [otxt]))):
                    self._consumer_ep(n, "kafka", "CONSUME", t, h, f"{otxt}.run")
            elif prop == "consume" and pk & {"amqplib", "amqp-connection-manager", "rascal"} and len(a) >= 2:
                q = _static_strings(idx, sf, a[0]) or [sf.node_text(a[0])[:40]]
                self._consumer_ep(n, "amqp", "CONSUME", q[0], a[1], f"{otxt}.consume")
            elif prop == "on" and pk & {"socket.io", "ws"} and a and _str(sf, a[0]) in ("connection", "connect") and len(a) >= 2:
                fn = _unwrap(a[1])
                if fn is None or fn.type not in FUNC_NODES:
                    self.facts.add("unresolved", DET, self.ev(n), file=sf.path, detail=f"WebSocket server '{otxt}' hands connections to {sf.node_text(a[1])[:40]}; its event handlers are not modelled")
                    continue
                ps = _params(sf, fn)
                sock = ps[0] if ps else None
                if not sock:
                    continue
                for c in walk(fn.child_by_field_name("body") or fn):
                    if c.type != "call_expression":
                        continue
                    cf = c.child_by_field_name("function")
                    if cf is None or cf.type != "member_expression" or sf.node_text(cf.child_by_field_name("object")) != sock or sf.node_text(cf.child_by_field_name("property")) not in ("on", "once"):
                        continue
                    ca = _args(c.child_by_field_name("arguments"))
                    ev_name = _str(sf, ca[0]) if ca and ca[0].type == "string" else None
                    if not ev_name or ev_name in self.WS_LIFECYCLE or len(ca) < 2:
                        continue
                    self._consumer_ep(c, "websocket", "WS", ev_name, ca[-1], f"{sock}.on('{ev_name}')")

    def grpc_clients(self):
        sf, facts = self.sf, self.facts
        if not any("grpc" in v for v in sf.bindings.values()):
            return
        for n in walk(sf.tree.root_node):
            if n.type != "new_expression":
                continue
            ctor = n.child_by_field_name("constructor"); args = n.child_by_field_name("arguments")
            ct = sf.node_text(ctor) if ctor is not None else ""
            if not (ct.split(".")[0] in self.grpc_locals or ct.endswith("Client") or re.search(r"Service$", ct)) or args is None or not args.named_child_count:
                continue
            if ct.split(".")[-1] in ("Server", "Metadata"):
                continue
            a0 = args.named_children[0]
            addr = _str(sf, a0)
            if addr is None:
                m = re.search(r"process\.env\.([A-Z0-9_]+)", _url_text(self.idx, sf, a0) or sf.node_text(a0))
                addr = ("env:" + m.group(1)) if m else None
            if addr is None:
                continue
            host = addr if addr.startswith("env:") else addr.split(":")[0]
            facts.add("outbound_call", DET, self.ev(n), file=sf.path, protocol="grpc", operation="grpc client", sdk_service=None, host=host, entity_kind="system", package="grpc",
                      insecure="createInsecure" in sf.text, service_hint=ct.split(".")[-1])
