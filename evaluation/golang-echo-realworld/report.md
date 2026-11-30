# code2design report: golang-echo-realworld

Commit `e578590b51e9`, code2design 0.6.0, IR 0.3.

## Threat model status

Black Duck's five steps (scoping, data gathering, system model, attack model, risk analysis; single source, see docs/threat-modeling-alignment.md) and how far this run takes each.

| Step | Done by the tool | Left to the team |
|---|---|---|
| 1. Scoping | include **; exclude nothing; 0 elements marked out of scope | agree scope and depth with stakeholders; record it with `mark_out_of_scope` |
| 2. Data gathering | 8 source files, 1 deployment descriptors and 1 manifests produced facts | interviews, architecture documents, runtime configuration not in the repository |
| 3. System model | 33 processes, 6 data stores, 1 external entities, 1 trust boundaries, 55 flows; diagrams/dfd-*.mmd, diagrams/threat-model.mmd | review names, boundaries and anything listed under Gaps |
| 4. Attack model | 3 threat-agent groups, 2 assets, 20 entry points | add agents with motivation and capability, and assets code cannot show (`add_threat_agent`, `add_asset`) |
| 5. Risk analysis | not performed by the tool: 6 MISSING, 0 WEAK, 0 UNVERIFIED rows in traceability-matrix.md; 0 assessed by the team | rate likelihood and impact, decide mitigations, record decisions with `assess` |

## Scope

Analyzed `golang-echo-realworld` at depth 2 (L0 context, L1 components, L2 handlers and modules). Include globs: **. Exclude globs: none.

## Inputs (data gathering)

What the model was built from. The logical view comes from source code; the deployment view from descriptors; overrides record human decisions.

| Input | Files | Examples |
|---|---|---|
| Source code (logical view) | 8 | handler/routes.go, main.go, model/article.go, model/user.go ... |
| Deployment descriptors (deployment view) | 1 | Dockerfile |
| Dependency manifests | 1 | go.mod |
| Overrides (human decisions) | 0 | - |
| Source files read, nothing recognized | 13 | article/article.go, db/db.go, docs/docs.go, handler/article.go ... |

## Coverage

| Language | Files parsed |
|---|---|
| go | 24 |
| (test files, not modelled) | 3 |

Detectors: config@0.5, go@0.5, synth@0.6.0

Facts: app 3, boundary_hint 1, control 4, dependencies 1, entry_point 20, listener 1, module 1, router 10, router_mount 9, schema 5, store_access 48

## Model

| Collection | Count |
|---|---|
| processes | 33 |
| entities | 1 |
| stores | 6 |
| boundaries | 1 |
| flows | 55 |
| entry_points | 20 |
| controls | 3 |
| weaknesses | 15 |
| schemas | 5 |
| assets | 2 |
| threat_agents | 3 |
| gaps | 10 |

## Attack surface

Entry points are where a threat agent first touches the system; exit points are where data leaves it; dependencies are code the team did not write.

- **http**: 20 entry points, 4 without a detected authentication control (0 of them published outside the deployment), 11 guarded by conditionally registered middleware
- **listeners**: main.go port "127.0.0.1:8585"
- **exit points carrying sensitive data**: none detected
- **third-party dependencies**: 37 declared in go.mod; those recognized as stores, SDKs or auth middleware appear in the model, the rest are unmodelled attack surface
- **weaknesses**: 15 info (see stride-table.md and findings.sarif)

### Third-party components

Code the team did not write. Roles come from the recognizers; packages with no role are not modelled. Vulnerability status is not looked up (use an SCA tool).

| Package | Declared version | Ecosystem | Manifest | Role in the model |
|---|---|---|---|---|
| github.com/KyleBanks/depth | - | go | go.mod | - |
| github.com/PuerkitoBio/purell | - | go | go.mod | - |
| github.com/PuerkitoBio/urlesc | - | go | go.mod | - |
| github.com/alecthomas/template | - | go | go.mod | - |
| github.com/davecgh/go-spew | - | go | go.mod | - |
| github.com/dgrijalva/jwt-go | - | go | go.mod | - |
| github.com/go-openapi/jsonpointer | - | go | go.mod | - |
| github.com/go-openapi/jsonreference | - | go | go.mod | - |
| github.com/go-openapi/spec | - | go | go.mod | - |
| github.com/go-openapi/swag | - | go | go.mod | - |
| github.com/go-playground/locales | - | go | go.mod | - |
| github.com/go-playground/universal-translator | - | go | go.mod | - |
| github.com/gosimple/slug | - | go | go.mod | - |
| github.com/jinzhu/gorm | - | go | go.mod | - |
| github.com/jinzhu/inflection | - | go | go.mod | - |
| github.com/labstack/echo/v4 | - | go | go.mod | - |
| github.com/labstack/gommon | - | go | go.mod | - |
| github.com/leodido/go-urn | - | go | go.mod | - |
| github.com/mailru/easyjson | - | go | go.mod | - |
| github.com/mattn/go-colorable | - | go | go.mod | - |
| github.com/mattn/go-isatty | - | go | go.mod | - |
| github.com/mattn/go-sqlite3 | - | go | go.mod | - |
| github.com/pmezard/go-difflib | - | go | go.mod | - |
| github.com/rainycape/unidecode | - | go | go.mod | - |
| github.com/stretchr/testify | - | go | go.mod | - |
| github.com/swaggo/echo-swagger | - | go | go.mod | - |
| github.com/swaggo/files | - | go | go.mod | - |
| github.com/swaggo/swag | - | go | go.mod | - |
| github.com/valyala/bytebufferpool | - | go | go.mod | - |
| github.com/valyala/fasttemplate | - | go | go.mod | - |
| golang.org/x/crypto | - | go | go.mod | - |
| golang.org/x/net | - | go | go.mod | - |
| golang.org/x/sys | - | go | go.mod | - |
| golang.org/x/text | - | go | go.mod | - |
| golang.org/x/tools | - | go | go.mod | - |
| gopkg.in/go-playground/validator.v9 | - | go | go.mod | - |
| gopkg.in/yaml.v2 | - | go | go.mod | - |

### Entry points

| Entry point | Exposure | Controls (registration order) | Reaches |
|---|---|---|---|
| GET /api/tags | unknown | middleware.CORSWithConfig | SQLite: Tag |
| POST /api/articles/{slug}/favorite | unknown | middleware.CORSWithConfig, middleware.JWTWithConfig (conditional) | SQLite: Article, SQLite: User |
| GET /api/articles | unknown | middleware.CORSWithConfig, middleware.JWTWithConfig (conditional) | SQLite: Article, SQLite: Tag, SQLite: Follow, SQLite: User, SQLite (table unresolved) |
| DELETE /api/articles/{slug}/favorite | unknown | middleware.CORSWithConfig, middleware.JWTWithConfig (conditional) | SQLite: Article, SQLite: User |
| GET /api/user | unknown | middleware.CORSWithConfig, jwtMiddleware | SQLite: User |
| POST /api/users/login | unknown | middleware.CORSWithConfig | SQLite: User |
| POST /api/profiles/{username}/follow | unknown | middleware.CORSWithConfig, jwtMiddleware | SQLite: Follow, SQLite: User |
| GET /swagger/* | unknown | middleware.CORSWithConfig | - |
| GET /api/articles/{slug}/comments | unknown | middleware.CORSWithConfig, middleware.JWTWithConfig (conditional) | SQLite: Article |
| GET /api/profiles/{username} | unknown | middleware.CORSWithConfig, jwtMiddleware | SQLite: Follow, SQLite: User |
| GET /api/articles/{slug} | unknown | middleware.CORSWithConfig, middleware.JWTWithConfig (conditional) | SQLite: Article |
| PUT /api/user | unknown | middleware.CORSWithConfig, jwtMiddleware | SQLite: User |
| DELETE /api/articles/{slug} | unknown | middleware.CORSWithConfig, middleware.JWTWithConfig (conditional) | SQLite: Article |
| POST /api/articles | unknown | middleware.CORSWithConfig, middleware.JWTWithConfig (conditional) | SQLite: Article, SQLite: Tag, SQLite: User |
| DELETE /api/articles/{slug}/comments/{id} | unknown | middleware.CORSWithConfig, middleware.JWTWithConfig (conditional) | SQLite: Comment |
| POST /api/articles/{slug}/comments | unknown | middleware.CORSWithConfig, middleware.JWTWithConfig (conditional) | SQLite: Article, SQLite: Comment |
| DELETE /api/profiles/{username}/follow | unknown | middleware.CORSWithConfig, jwtMiddleware | SQLite: Follow, SQLite: User |
| POST /api/users | unknown | middleware.CORSWithConfig | SQLite: User |
| PUT /api/articles/{slug} | unknown | middleware.CORSWithConfig, middleware.JWTWithConfig (conditional) | SQLite: Article, SQLite: Tag |
| GET /api/articles/feed | unknown | middleware.CORSWithConfig, middleware.JWTWithConfig (conditional) | SQLite: Article, SQLite: Follow, SQLite (table unresolved) |

### Weaknesses

| Severity | CWE | Weakness | Location |
|---|---|---|---|
| info | CWE-306 | no authentication control detected on GET /swagger/* | main.go:32 |
| info | CWE-306 | authentication on POST /api/articles/{slug}/comments depends on a conditionally registered control (middleware.JWTWithConfig) | handler/routes.go:39 |
| info | CWE-306 | authentication on POST /api/articles/{slug}/favorite depends on a conditionally registered control (middleware.JWTWithConfig) | handler/routes.go:41 |
| info | CWE-306 | authentication on GET /api/articles depends on a conditionally registered control (middleware.JWTWithConfig) | handler/routes.go:43 |
| info | CWE-306 | no authentication control detected on POST /api/users/login | handler/routes.go:13 |
| info | CWE-306 | authentication on GET /api/articles/feed depends on a conditionally registered control (middleware.JWTWithConfig) | handler/routes.go:36 |
| info | CWE-306 | no authentication control detected on GET /api/tags | handler/routes.go:48 |
| info | CWE-306 | no authentication control detected on POST /api/users | handler/routes.go:12 |
| info | CWE-306 | authentication on DELETE /api/articles/{slug}/favorite depends on a conditionally registered control (middleware.JWTWithConfig) | handler/routes.go:42 |
| info | CWE-306 | authentication on DELETE /api/articles/{slug} depends on a conditionally registered control (middleware.JWTWithConfig) | handler/routes.go:38 |
| info | CWE-306 | authentication on GET /api/articles/{slug} depends on a conditionally registered control (middleware.JWTWithConfig) | handler/routes.go:44 |
| info | CWE-306 | authentication on PUT /api/articles/{slug} depends on a conditionally registered control (middleware.JWTWithConfig) | handler/routes.go:37 |
| info | CWE-306 | authentication on POST /api/articles depends on a conditionally registered control (middleware.JWTWithConfig) | handler/routes.go:35 |
| info | CWE-306 | authentication on DELETE /api/articles/{slug}/comments/{id} depends on a conditionally registered control (middleware.JWTWithConfig) | handler/routes.go:40 |
| info | CWE-306 | authentication on GET /api/articles/{slug}/comments depends on a conditionally registered control (middleware.JWTWithConfig) | handler/routes.go:45 |

### External entities

| Entity | Kind | Host |
|---|---|---|
| HTTP client | system | - |

### Data stores

| Store | Technology | Data classes | Encryption at rest | Boundary |
|---|---|---|---|---|
| SQLite: Article | sqlite | - | unknown | - |
| SQLite: Tag | sqlite | - | unknown | - |
| SQLite: Follow | sqlite | - | unknown | - |
| SQLite: User | sqlite | credential, pii | unknown | - |
| SQLite: Comment | sqlite | - | unknown | - |
| SQLite (table unresolved) | sqlite | - | unknown | - |

## Diagrams

diagrams/dfd-l0.mmd, dfd-l1.mmd and threat-model.mmd; 3 L2 views (dfd-l2-*.mmd); 20 of 20 entry points have a sequence diagram (flow-*.mmd), chosen public and unauthenticated first, then by the stores and services they reach. Each DFD keeps at most 25 nodes and 40 edges: lower-weight elements are collapsed into nodes marked (+N) and omitted flows are counted in a note on the diagram; model.ir.json has everything.

## Lint

- **warning** `asset-without-control` Anonymous HTTP caller reaches Personal data (PII) with no control that stops it (row trace:juvqrkzocp)
- **warning** `asset-without-control` Authenticated HTTP caller reaches Personal data (PII) with no control that stops it (row trace:tmmg2jtr3b)
- **warning** `asset-without-control` Insider with access to container: app reaches Personal data (PII) with no control that stops it (row trace:qaupbvqd5f)
- **warning** `asset-without-control` Anonymous HTTP caller reaches User credentials with no control that stops it (row trace:qmuqz3mvqz)
- **warning** `asset-without-control` Authenticated HTTP caller reaches User credentials with no control that stops it (row trace:gkomxoc5gi)
- **warning** `asset-without-control` Insider with access to container: app reaches User credentials with no control that stops it (row trace:ij2nl2etwo)
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /swagger/* handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /api/users/login handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /api/users handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /api/tags handler
- **info** `black-hole-or-miracle` process GET /swagger/* handler has only inputs; a detector may be missing
- **info** `unknown-link-attributes` SQLite: Follow -> article: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` HTTP client -> GET /api/articles handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: User -> article: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: Comment -> article: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` user -> SQLite: User: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` article -> SQLite: Comment: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` HTTP client -> DELETE /api/articles/{slug}/favorite handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` article -> SQLite: User: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` HTTP client -> PUT /api/articles/{slug} handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` HTTP client -> DELETE /api/articles/{slug} handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` user -> SQLite: Follow: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` HTTP client -> GET /api/articles/{slug} handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: Follow -> user: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` HTTP client -> GET /api/articles/{slug}/comments handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` HTTP client -> DELETE /api/articles/{slug}/comments/{id} handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: Tag -> article: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite (table unresolved) -> article: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` article -> SQLite: Article: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: Article -> article: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` HTTP client -> GET /api/articles/feed handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` HTTP client -> POST /api/articles/{slug}/comments handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` HTTP client -> POST /api/articles handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: User -> user: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` HTTP client -> POST /api/articles/{slug}/favorite handler: authentication=unknown, encryption=unknown

## Inferred elements (dashed in diagrams)

- Anonymous HTTP caller (confidence 0.9): 20 entry points are reachable from outside, 15 of them without a detected authentication control
- Authenticated HTTP caller (confidence 0.9): 5 entry points require authentication; a holder of valid credentials is a distinct agent
- Insider with access to container: app (confidence 0.8): one insider agent per trust boundary, placed inside it; it reaches 6 data store(s), holds 0 secret(s) and processes 2 data asset(s)

## Gaps and questions

- `unresolved` main.go:32: the handler 'echoSwagger.WrapHandler' of GET /swagger/* in main.go could not be resolved; what it reaches is not modelled
- `unresolved` store/article.go:124: a sqlite access could not be traced to a table; it is shown as a separate store
- `unknown_attribute` main.go: Question: is TLS terminated in front of the HTTP listener of app? Inbound flows are marked encryption=unknown until answered.
- `unknown_attribute` store/article.go:228: Question: what is the authentication and encryption of the link to SQLite: Follow?
- `unknown_attribute` store/article.go:169: Question: what is the authentication and encryption of the link to SQLite: User?
- `unknown_attribute` store/article.go:253: Question: what is the authentication and encryption of the link to SQLite: Comment?
- `unknown_attribute` store/article.go:58: Question: what is the authentication and encryption of the link to SQLite: Tag?
- `unknown_attribute` store/article.go:124: Question: what is the authentication and encryption of the link to SQLite (table unresolved)?
- `unknown_attribute` store/article.go:52: Question: what is the authentication and encryption of the link to SQLite: Article?
- `unknown_attribute` model/user.go:10: Question: is SQLite: User encrypted at rest? It holds credential, pii.
