# code2design report: golang-gin-realworld

Commit `de2be2ab8832`, code2design 0.14.0, IR 0.4.

## Threat model status

Black Duck's five steps (scoping, data gathering, system model, attack model, risk analysis; single source, see docs/threat-modeling-alignment.md) and how far this run takes each.

| Step | Done by the tool | Left to the team |
|---|---|---|
| 1. Scoping | include **; exclude nothing; 0 elements marked out of scope | agree scope and depth with stakeholders; record it with `mark_out_of_scope` |
| 2. Data gathering | 7 source files, 0 deployment descriptors and 1 manifests produced facts | interviews, architecture documents, runtime configuration not in the repository |
| 3. System model | 28 processes, 9 data stores, 1 external entities, 1 trust boundaries, 58 flows; diagrams/dfd-*.mmd, diagrams/threat-model.mmd | review names, boundaries and anything listed under Gaps |
| 4. Attack model | 3 threat-agent groups, 2 assets, 19 entry points | add agents with motivation and capability, and assets code cannot show (`add_threat_agent`, `add_asset`) |
| 5. Risk analysis | not performed by the tool: 6 MISSING, 0 WEAK, 0 UNVERIFIED rows in traceability-matrix.md; 0 assessed by the team | rate likelihood and impact, decide mitigations, record decisions with `assess` |

## Scope

Analyzed `golang-gin-realworld` at depth 2 (L0 context, L1 components, L2 handlers and modules). Include globs: **. Exclude globs: none.

## Inputs (data gathering)

What the model was built from. The logical view comes from source code; the deployment view from descriptors; overrides record human decisions.

| Input | Files | Examples |
|---|---|---|
| Source code (logical view) | 7 | articles/models.go, articles/routers.go, common/database.go, hello.go ... |
| Deployment descriptors (deployment view) | 0 | - |
| Dependency manifests | 1 | go.mod |
| Overrides (human decisions) | 0 | - |
| Source files read, nothing recognized | 10 | articles/doc.go, articles/serializers.go, articles/validators.go, common/nullable.go ... |

## Coverage

| Language | Files parsed |
|---|---|
| go | 21 |
| (test files, not modelled) | 4 |

Detectors: config@0.5, go@0.5, synth@0.14.0

Facts: app 1, control 1, dependencies 1, entry_point 27, listener 1, module 1, router 10, router_mount 9, schema 7, store_access 55

## Model

| Collection | Count |
|---|---|
| processes | 28 |
| entities | 1 |
| stores | 9 |
| boundaries | 1 |
| flows | 58 |
| entry_points | 20 |
| controls | 1 |
| weaknesses | 7 |
| schemas | 7 |
| assets | 2 |
| threat_agents | 3 |
| gaps | 13 |

## Attack surface

Entry points are where a threat agent first touches the system; exit points are where data leaves it; dependencies are code the team did not write.

- **http**: 19 entry points, 7 without a detected authentication control (0 of them published outside the deployment); 1 infrastructure entry points (health, preflight, docs) not counted
- **listeners**: hello.go port ":" + port
- **exit points carrying sensitive data**: none detected
- **third-party dependencies**: 38 declared in go.mod; those recognized as stores, SDKs or auth middleware appear in the model, the rest are unmodelled attack surface
- **weaknesses**: 7 info (see stride-table.md and findings.sarif)

### Third-party components

Code the team did not write. Roles come from the recognizers; packages with no role are not modelled. Vulnerability status is not looked up (use an SCA tool).

| Package | Declared version | Ecosystem | Manifest | Role in the model |
|---|---|---|---|---|
| github.com/bytedance/sonic | - | go | go.mod | - |
| github.com/bytedance/sonic/loader | - | go | go.mod | - |
| github.com/cloudwego/base64x | - | go | go.mod | - |
| github.com/cloudwego/iasm | - | go | go.mod | - |
| github.com/davecgh/go-spew | - | go | go.mod | - |
| github.com/gabriel-vasile/mimetype | - | go | go.mod | - |
| github.com/gin-contrib/sse | - | go | go.mod | - |
| github.com/gin-gonic/gin | - | go | go.mod | - |
| github.com/go-playground/locales | - | go | go.mod | - |
| github.com/go-playground/universal-translator | - | go | go.mod | - |
| github.com/go-playground/validator/v10 | - | go | go.mod | - |
| github.com/goccy/go-json | - | go | go.mod | - |
| github.com/golang-jwt/jwt/v5 | - | go | go.mod | - |
| github.com/gosimple/slug | - | go | go.mod | - |
| github.com/gosimple/unidecode | - | go | go.mod | - |
| github.com/jinzhu/inflection | - | go | go.mod | - |
| github.com/jinzhu/now | - | go | go.mod | - |
| github.com/json-iterator/go | - | go | go.mod | - |
| github.com/klauspost/cpuid/v2 | - | go | go.mod | - |
| github.com/leodido/go-urn | - | go | go.mod | - |
| github.com/mattn/go-isatty | - | go | go.mod | - |
| github.com/mattn/go-sqlite3 | - | go | go.mod | - |
| github.com/modern-go/concurrent | - | go | go.mod | - |
| github.com/modern-go/reflect2 | - | go | go.mod | - |
| github.com/pelletier/go-toml/v2 | - | go | go.mod | - |
| github.com/pmezard/go-difflib | - | go | go.mod | - |
| github.com/stretchr/testify | - | go | go.mod | - |
| github.com/twitchyliquid64/golang-asm | - | go | go.mod | - |
| github.com/ugorji/go/codec | - | go | go.mod | - |
| golang.org/x/arch | - | go | go.mod | - |
| golang.org/x/crypto | - | go | go.mod | - |
| golang.org/x/net | - | go | go.mod | - |
| golang.org/x/sys | - | go | go.mod | - |
| golang.org/x/text | - | go | go.mod | - |
| google.golang.org/protobuf | - | go | go.mod | - |
| gopkg.in/yaml.v3 | - | go | go.mod | - |
| gorm.io/driver/sqlite | - | go | go.mod | data store client (sqlite) |
| gorm.io/gorm | - | go | go.mod | - |

### Entry points

| Entry point | Exposure | Controls (registration order) | Reaches |
|---|---|---|---|
| GET /api/tags | unknown | none | SQLite: TagModel |
| POST /api/articles/{slug}/favorite | unknown | users.AuthMiddleware | SQLite: UserModel, SQLite: ArticleModel, SQLite: ArticleUserModel, SQLite: TagModel, SQLite: FavoriteModel (+1) (may be incomplete, see below) |
| GET /api/articles | unknown | none | SQLite: UserModel, SQLite: ArticleUserModel, SQLite: TagModel, SQLite: FavoriteModel (may be incomplete, see below) |
| DELETE /api/articles/{slug}/favorite | unknown | users.AuthMiddleware | SQLite: UserModel, SQLite: ArticleModel, SQLite: ArticleUserModel, SQLite: TagModel, SQLite: FavoriteModel (+1) (may be incomplete, see below) |
| GET /api/user | unknown | users.AuthMiddleware | SQLite: UserModel |
| POST /api/users/login | unknown | none | SQLite: UserModel |
| POST /api/profiles/{username}/follow | unknown | users.AuthMiddleware | SQLite: FollowModel, SQLite: UserModel (may be incomplete, see below) |
| GET /api/articles/{slug}/comments | unknown | none | SQLite: UserModel, SQLite: ArticleModel, SQLite: ArticleUserModel, SQLite: TagModel, SQLite: article_tags (+1) (may be incomplete, see below) |
| GET /api/profiles/{username} | unknown | none | SQLite: UserModel (may be incomplete, see below) |
| GET /api/articles/{slug} | unknown | none | SQLite: UserModel, SQLite: ArticleModel, SQLite: ArticleUserModel, SQLite: TagModel, SQLite: article_tags (may be incomplete, see below) |
| PUT /api/user | unknown | users.AuthMiddleware | SQLite: UserModel, SQLite (table unresolved) (may be incomplete, see below) |
| DELETE /api/articles/{slug} | unknown | users.AuthMiddleware | SQLite: UserModel, SQLite: ArticleModel, SQLite: ArticleUserModel, SQLite: TagModel, SQLite: article_tags (may be incomplete, see below) |
| POST /api/articles | unknown | users.AuthMiddleware | SQLite: UserModel, SQLite: ArticleModel, SQLite: TagModel, SQLite (table unresolved) (may be incomplete, see below) |
| DELETE /api/articles/{slug}/comments/{id} | unknown | users.AuthMiddleware | SQLite: UserModel, SQLite: ArticleModel, SQLite: ArticleUserModel, SQLite: TagModel, SQLite: article_tags (+1) (may be incomplete, see below) |
| POST /api/articles/{slug}/comments | unknown | users.AuthMiddleware | SQLite: UserModel, SQLite: ArticleModel, SQLite: ArticleUserModel, SQLite: TagModel, SQLite: article_tags (+1) (may be incomplete, see below) |
| DELETE /api/profiles/{username}/follow | unknown | users.AuthMiddleware | SQLite: FollowModel, SQLite: UserModel (may be incomplete, see below) |
| GET /api/ping (infrastructure) | unknown | none | - |
| POST /api/users | unknown | none | SQLite: UserModel, SQLite (table unresolved) (may be incomplete, see below) |
| PUT /api/articles/{slug} | unknown | users.AuthMiddleware | SQLite: UserModel, SQLite: ArticleModel, SQLite: ArticleUserModel, SQLite: TagModel, SQLite: article_tags (may be incomplete, see below) |
| GET /api/articles/feed | unknown | users.AuthMiddleware | SQLite: UserModel, SQLite: ArticleModel, SQLite: ArticleUserModel, SQLite: TagModel, SQLite: FavoriteModel (+1) (may be incomplete, see below) |

### Where reach may be incomplete

16 of 20 entry points pass through code the tool could not follow to the end. What they read, write or call there is missing from the model: check these places by hand. An entry point not listed here can still miss something the tool has no sign of (an ORM loading related rows, a framework hook that runs around the handler).

| Location | Call | Why | Entry points |
|---|---|---|---|
| users/models.go:115 | UserModel.isFollowing() | UserModel.isFollowing() uses gorm.io/gorm, but no table or collection access in it was recognised | DELETE /api/articles/{slug}/favorite, DELETE /api/profiles/{username}/follow, GET /api/articles, GET /api/articles/feed (+8) |
| articles/models.go:55 | GetArticleUserModel() | GetArticleUserModel() uses gorm.io/gorm, but no table or collection access in it was recognised | DELETE /api/articles/{slug}, DELETE /api/articles/{slug}/comments/{id}, DELETE /api/articles/{slug}/favorite, GET /api/articles (+6) |
| articles/models.go:77 | ArticleModel.isFavoriteBy() | ArticleModel.isFavoriteBy() uses gorm.io/gorm, but no table or collection access in it was recognised | DELETE /api/articles/{slug}/favorite, GET /api/articles/{slug}, POST /api/articles, POST /api/articles/{slug}/favorite (+1) |
| articles/models.go:147 | - | reaches SQLite (table unresolved), whose table or collection the tool could not name | POST /api/articles, POST /api/articles/{slug}/comments, POST /api/users, PUT /api/user |
| articles/routers.go:113 | ArticleUpdate() | ArticleUpdate() uses gorm.io/gorm, but no table or collection access in it was recognised | PUT /api/articles/{slug} |

### Weaknesses

| Severity | CWE | Weakness | Location |
|---|---|---|---|
| info | CWE-306 | no authentication control detected on GET /api/articles | articles/routers.go:28 |
| info | CWE-306 | no authentication control detected on POST /api/users/login | users/routers.go:15 |
| info | CWE-306 | no authentication control detected on GET /api/tags | articles/routers.go:35 |
| info | CWE-306 | no authentication control detected on POST /api/users | users/routers.go:13 |
| info | CWE-306 | no authentication control detected on GET /api/profiles/{username} | users/routers.go:26 |
| info | CWE-306 | no authentication control detected on GET /api/articles/{slug} | articles/routers.go:30 |
| info | CWE-306 | no authentication control detected on GET /api/articles/{slug}/comments | articles/routers.go:31 |

### External entities

| Entity | Kind | Host |
|---|---|---|
| HTTP client | system | - |

### Data stores

| Store | Technology | Data classes | Encryption at rest | Boundary |
|---|---|---|---|---|
| SQLite: FollowModel | sqlite | - | unknown | - |
| SQLite: UserModel | sqlite | credential, pii | unknown | - |
| SQLite: ArticleModel | sqlite | - | unknown | - |
| SQLite: ArticleUserModel | sqlite | - | unknown | - |
| SQLite: TagModel | sqlite | - | unknown | - |
| SQLite: FavoriteModel | sqlite | - | unknown | - |
| SQLite: article_tags | sqlite | - | unknown | - |
| SQLite: CommentModel | sqlite | - | unknown | - |
| SQLite (table unresolved) | sqlite | - | unknown | - |

## Diagrams

diagrams/dfd-l0.mmd, dfd-l1.mmd and threat-model.mmd; 2 L2 views (dfd-l2-*.mmd); 20 of 20 entry points have a sequence diagram (flow-*.mmd), chosen public and unauthenticated first, then by the stores and services they reach. Each DFD keeps at most 25 nodes and 40 edges: lower-weight elements are collapsed into nodes marked (+N) and omitted flows are counted in a note on the diagram; model.ir.json has everything.

## Lint

- **warning** `asset-without-control` Anonymous HTTP caller reaches Personal data (PII) with no control that stops it (row trace:juvqrkzocp)
- **warning** `asset-without-control` Authenticated HTTP caller reaches Personal data (PII) with no control that stops it (row trace:tmmg2jtr3b)
- **warning** `asset-without-control` Insider with access to repository: golang-gin-realworld reaches Personal data (PII) with no control that stops it (row trace:onha3idmra)
- **warning** `asset-without-control` Anonymous HTTP caller reaches User credentials with no control that stops it (row trace:qmuqz3mvqz)
- **warning** `asset-without-control` Authenticated HTTP caller reaches User credentials with no control that stops it (row trace:gkomxoc5gi)
- **warning** `asset-without-control` Insider with access to repository: golang-gin-realworld reaches User credentials with no control that stops it (row trace:sshoxvypi4)
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /api/users handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /api/articles handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /api/articles/{slug}/comments handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /api/articles/{slug} handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /api/tags handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /api/ping handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /api/profiles/{username} handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /api/users/login handler
- **info** `black-hole-or-miracle` process middlewares has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /api/ping handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /api/user handler has only inputs; a detector may be missing
- **info** `unknown-link-attributes` SQLite: UserModel -> models: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: CommentModel -> models: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` models -> SQLite: FollowModel: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` models -> SQLite: TagModel: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: UserModel -> middlewares: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: ArticleUserModel -> models: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` models -> SQLite (table unresolved): authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: article_tags -> models: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` models -> SQLite: FavoriteModel: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: FollowModel -> models: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: ArticleModel -> models: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` models -> SQLite: ArticleModel: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: UserModel -> models: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` models -> SQLite: CommentModel: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` models -> SQLite: article_tags: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: FavoriteModel -> models: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` models -> SQLite (table unresolved): authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` SQLite: TagModel -> models: authentication=unknown, encryption=unknown

## Inferred elements (dashed in diagrams)

- repository: golang-gin-realworld (confidence 0.5): no container, Kubernetes or IaC boundary covers these processes; the repository itself is used as the trust boundary
- Anonymous HTTP caller (confidence 0.9): 19 entry points are reachable from outside, 7 of them without a detected authentication control
- Insider with access to repository: golang-gin-realworld (confidence 0.8): one insider agent per trust boundary, placed inside it; it reaches 9 data store(s), holds 0 secret(s) and processes 2 data asset(s)
- Authenticated HTTP caller (confidence 0.9): 12 entry points require authentication; a holder of valid credentials is a distinct agent

## Gaps and questions

- `unresolved` articles/models.go:147: a sqlite access could not be traced to a table; it is shown as a separate store
- `no_boundary_info` : no docker compose, Dockerfile, Kubernetes or Terraform descriptors were found; the repository is the only trust boundary
- `unknown_attribute` hello.go: Question: is TLS terminated in front of the HTTP listener of golang-gin-realworld? Inbound flows are marked encryption=unknown until answered.
- `unknown_attribute` users/models.go:86: Question: what is the authentication and encryption of the link to SQLite: UserModel?
- `unknown_attribute` articles/models.go:161: Question: what is the authentication and encryption of the link to SQLite: CommentModel?
- `unknown_attribute` users/models.go:105: Question: what is the authentication and encryption of the link to SQLite: FollowModel?
- `unknown_attribute` articles/models.go:361: Question: what is the authentication and encryption of the link to SQLite: TagModel?
- `unknown_attribute` articles/models.go:154: Question: what is the authentication and encryption of the link to SQLite: ArticleUserModel?
- `unknown_attribute` users/models.go:95: Question: what is the authentication and encryption of the link to SQLite (table unresolved)?
- `unknown_attribute` articles/models.go:154: Question: what is the authentication and encryption of the link to SQLite: article_tags?
- `unknown_attribute` articles/models.go:132: Question: what is the authentication and encryption of the link to SQLite: FavoriteModel?
- `unknown_attribute` articles/models.go:154: Question: what is the authentication and encryption of the link to SQLite: ArticleModel?
- `unknown_attribute` users/models.go:16: Question: is SQLite: UserModel encrypted at rest? It holds credential, pii.
