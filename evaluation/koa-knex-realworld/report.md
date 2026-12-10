# code2design report: koa-knex-realworld

Commit `602e234139c4`, code2design 0.12.0, IR 0.4.

## Threat model status

Black Duck's five steps (scoping, data gathering, system model, attack model, risk analysis; single source, see docs/threat-modeling-alignment.md) and how far this run takes each.

| Step | Done by the tool | Left to the team |
|---|---|---|
| 1. Scoping | include **; exclude nothing; 0 elements marked out of scope | agree scope and depth with stakeholders; record it with `mark_out_of_scope` |
| 2. Data gathering | 14 source files, 0 deployment descriptors and 1 manifests produced facts | interviews, architecture documents, runtime configuration not in the repository |
| 3. System model | 30 processes, 7 data stores, 1 external entities, 1 trust boundaries, 67 flows; diagrams/dfd-*.mmd, diagrams/threat-model.mmd | review names, boundaries and anything listed under Gaps |
| 4. Attack model | 3 threat-agent groups, 0 assets, 19 entry points | add agents with motivation and capability, and assets code cannot show (`add_threat_agent`, `add_asset`) |
| 5. Risk analysis | not performed by the tool: 0 MISSING, 0 WEAK, 0 UNVERIFIED rows in traceability-matrix.md; 0 assessed by the team | rate likelihood and impact, decide mitigations, record decisions with `assess` |

## Scope

Analyzed `koa-knex-realworld` at depth 2 (L0 context, L1 components, L2 handlers and modules). Include globs: **. Exclude globs: none.

## Inputs (data gathering)

What the model was built from. The logical view comes from source code; the deployment view from descriptors; overrides record human decisions.

| Input | Files | Examples |
|---|---|---|
| Source code (logical view) | 14 | src/controllers/articles-controller.js, src/controllers/comments-controller.js, src/controllers/profiles-controller.js, src/controllers/tags-controller.js ... |
| Deployment descriptors (deployment view) | 0 | - |
| Dependency manifests | 1 | package.json |
| Overrides (human decisions) | 0 | - |
| Source files read, nothing recognized | 21 | knexfile.js, src/controllers/index.js, src/lib/bootstrap.js, src/lib/env.js ... |

## Coverage

| Language | Files parsed |
|---|---|
| javascript | 35 |
| (test files, not modelled) | 0 |

Detectors: config@0.5, js@0.5, synth@0.12.0

Facts: app 1, control 14, dependencies 1, entry_point 19, listener 1, module 1, route_hook 8, router 7, router_mount 6, store_access 60, unresolved 1, weakness 1

## Model

| Collection | Count |
|---|---|
| processes | 30 |
| entities | 1 |
| stores | 7 |
| boundaries | 1 |
| flows | 67 |
| entry_points | 19 |
| controls | 5 |
| weaknesses | 8 |
| schemas | 0 |
| assets | 0 |
| threat_agents | 3 |
| gaps | 10 |

## Attack surface

Entry points are where a threat agent first touches the system; exit points are where data leaves it; dependencies are code the team did not write.

- **http**: 19 entry points, 7 without a detected authentication control (0 of them published outside the deployment)
- **listeners**: src/lib/server.js port port
- **exit points carrying sensitive data**: none detected
- **third-party dependencies**: 32 declared in package.json; those recognized as stores, SDKs or auth middleware appear in the model, the rest are unmodelled attack surface
- **weaknesses**: 1 medium, 7 info (see stride-table.md and findings.sarif)

### Third-party components

Code the team did not write. Roles come from the recognizers; packages with no role are not modelled. Vulnerability status is not looked up (use an SCA tool).

| Package | Declared version | Ecosystem | Manifest | Role in the model |
|---|---|---|---|---|
| bcrypt | ^5.0.0 | npm | package.json | - |
| config | ^3.0.1 | npm | package.json | - |
| date-fns | ^1.30.1 | npm | package.json | - |
| dotenv | ^6.2.0 | npm | package.json | - |
| humps | ^2.0.0 | npm | package.json | - |
| join-js | ^1.0.1 | npm | package.json | - |
| jsonwebtoken | ^8.4.0 | npm | package.json | - |
| kcors | 2.2.2 | npm | package.json | - |
| knex | 0.19.5 | npm | package.json | data store client (sql) |
| koa | ^2.6.2 | npm | package.json | - |
| koa-bodyparser | ^4.2.1 | npm | package.json | - |
| koa-helmet | ^4.0.0 | npm | package.json | - |
| koa-jwt | ^3.5.1 | npm | package.json | - |
| koa-logger | ^3.2.0 | npm | package.json | - |
| koa-response-time | ^2.1.0 | npm | package.json | - |
| koa-router | ^7.4.0 | npm | package.json | - |
| koa-x-request-id | ^2.0.0 | npm | package.json | - |
| lodash | ^4.17.21 | npm | package.json | - |
| mississippi | ^3.0.0 | npm | package.json | - |
| p-event | ^2.1.0 | npm | package.json | - |
| pg | ^7.7.1 | npm | package.json | - |
| pino | ^5.10.6 | npm | package.json | - |
| pino-colada | ^1.4.4 | npm | package.json | - |
| qs | ^6.6.0 | npm | package.json | - |
| request | ^2.88.0 | npm | package.json | - |
| request-promise | ^4.2.0 | npm | package.json | - |
| slug | ^0.9.3 | npm | package.json | - |
| sqlite3 | ^4.0.4 | npm | package.json | - |
| stoppable | ^1.1.0 | npm | package.json | - |
| uuid | ^3.3.2 | npm | package.json | - |
| validator | ^10.10.0 | npm | package.json | - |
| yup | ^0.26.6 | npm | package.json | - |

### Entry points

| Entry point | Exposure | Controls (registration order) | Reaches |
|---|---|---|---|
| GET /api/tags | unknown | helmet, cors | Postgres: tags, Postgres: users |
| POST /api/articles/{slug}/favorite | unknown | helmet, cors, auth | Postgres: favorites, Postgres: articles_tags, Postgres: followers, Postgres: tags, Postgres: users (+1) |
| GET /api/articles | unknown | helmet, cors | Postgres: favorites, Postgres: articles_tags, Postgres: followers, Postgres: tags, Postgres: users (+1) |
| DELETE /api/articles/{slug}/favorite | unknown | helmet, cors, auth | Postgres: favorites, Postgres: articles_tags, Postgres: followers, Postgres: tags, Postgres: users (+1) |
| GET /api/user | unknown | helmet, cors, auth | Postgres: users |
| DELETE /api/articles/{slug}/comments/{comment} | unknown | helmet, cors, auth | Postgres: favorites, Postgres: articles_tags, Postgres: followers, Postgres: comments, Postgres: tags (+2) |
| POST /api/users/login | unknown | helmet, cors | Postgres: users |
| POST /api/profiles/{username}/follow | unknown | helmet, cors, auth | Postgres: followers, Postgres: users |
| GET /api/articles/{slug}/comments | unknown | helmet, cors | Postgres: favorites, Postgres: articles_tags, Postgres: followers, Postgres: comments, Postgres: tags (+2) |
| GET /api/profiles/{username} | unknown | helmet, cors | Postgres: followers, Postgres: users |
| GET /api/articles/{slug} | unknown | helmet, cors | Postgres: favorites, Postgres: articles_tags, Postgres: followers, Postgres: tags, Postgres: users (+1) |
| PUT /api/user | unknown | helmet, cors, auth | Postgres: users |
| DELETE /api/articles/{slug} | unknown | helmet, cors, auth | Postgres: favorites, Postgres: articles_tags, Postgres: followers, Postgres: tags, Postgres: users (+1) |
| POST /api/articles | unknown | helmet, cors, auth | Postgres: articles_tags, Postgres: tags, Postgres: users, Postgres: articles |
| POST /api/articles/{slug}/comments | unknown | helmet, cors, auth | Postgres: favorites, Postgres: articles_tags, Postgres: followers, Postgres: comments, Postgres: tags (+2) |
| DELETE /api/profiles/{username}/follow | unknown | helmet, cors, auth | Postgres: followers, Postgres: users |
| POST /api/users | unknown | helmet, cors | Postgres: users |
| PUT /api/articles/{slug} | unknown | helmet, cors, auth | Postgres: favorites, Postgres: articles_tags, Postgres: followers, Postgres: tags, Postgres: users (+1) |
| GET /api/articles/feed | unknown | helmet, cors, auth | Postgres: favorites, Postgres: articles_tags, Postgres: followers, Postgres: tags, Postgres: users (+1) |

### Weaknesses

| Severity | CWE | Weakness | Location |
|---|---|---|---|
| medium | CWE-942 | cors() with default or wildcard origin | src/lib/app.js:30 |
| info | CWE-306 | no authentication control detected on GET /api/articles | src/routes/articles-router.js:10 |
| info | CWE-306 | no authentication control detected on POST /api/users/login | src/routes/users-router.js:7 |
| info | CWE-306 | no authentication control detected on GET /api/tags | src/routes/tags-router.js:5 |
| info | CWE-306 | no authentication control detected on POST /api/users | src/routes/users-router.js:8 |
| info | CWE-306 | no authentication control detected on GET /api/profiles/{username} | src/routes/profiles-router.js:9 |
| info | CWE-306 | no authentication control detected on GET /api/articles/{slug} | src/routes/articles-router.js:15 |
| info | CWE-306 | no authentication control detected on GET /api/articles/{slug}/comments | src/routes/articles-router.js:22 |

### External entities

| Entity | Kind | Host |
|---|---|---|
| HTTP client | system | - |

### Data stores

| Store | Technology | Data classes | Encryption at rest | Boundary |
|---|---|---|---|---|
| Postgres: favorites | postgres | - | unknown | - |
| Postgres: articles_tags | postgres | - | unknown | - |
| Postgres: followers | postgres | - | unknown | - |
| Postgres: comments | postgres | - | unknown | - |
| Postgres: tags | postgres | - | unknown | - |
| Postgres: users | postgres | - | unknown | - |
| Postgres: articles | postgres | - | unknown | - |

## Diagrams

diagrams/dfd-l0.mmd, dfd-l1.mmd and threat-model.mmd; 3 L2 views (dfd-l2-*.mmd); 19 of 19 entry points have a sequence diagram (flow-*.mmd), chosen public and unauthenticated first, then by the stores and services they reach. Each DFD keeps at most 25 nodes and 40 edges: lower-weight elements are collapsed into nodes marked (+N) and omitted flows are counted in a note on the diagram; model.ir.json has everything.

## Lint

- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /api/users/login handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /api/users handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /api/tags handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /api/articles/{slug}/comments handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /api/articles handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /api/articles/{slug} handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /api/profiles/{username} handler
- **warning** `weakness-permissive-cors` CWE-942 cors() with default or wildcard origin (src/lib/app.js:30)
- **info** `black-hole-or-miracle` process user-middleware has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /api/articles/feed handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /api/tags handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /api/articles handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /api/articles/{slug}/comments handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /api/profiles/{username} handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /api/articles/{slug} handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process comments-controller has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process articles-controller has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /api/user handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process profiles-controller has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process POST /api/users/login handler has only inputs; a detector may be missing
- **info** `unknown-link-attributes` Postgres: followers -> GET /api/articles/{slug}/comments handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` DELETE /api/articles/{slug} handler -> Postgres: articles: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: articles -> articles-controller: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` PUT /api/articles/{slug} handler -> Postgres: articles_tags: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: followers -> profiles-controller: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` POST /api/articles/{slug}/favorite handler -> Postgres: articles: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: tags -> GET /api/articles handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` DELETE /api/articles/{slug}/favorite handler -> Postgres: favorites: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` DELETE /api/articles/{slug}/favorite handler -> Postgres: articles: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: articles_tags -> GET /api/articles handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: followers -> GET /api/articles handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` POST /api/articles/{slug}/comments handler -> Postgres: comments: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: articles_tags -> GET /api/articles/feed handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: tags -> GET /api/articles/feed handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: followers -> GET /api/articles/feed handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: comments -> comments-controller: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: users -> user-middleware: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` DELETE /api/articles/{slug} handler -> Postgres: favorites: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: favorites -> GET /api/articles handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: articles_tags -> articles-controller: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` DELETE /api/articles/{slug}/comments/{comment} handler -> Postgres: comments: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` POST /api/articles handler -> Postgres: articles: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: favorites -> articles-controller: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: users -> articles-controller: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: followers -> articles-controller: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` POST /api/articles handler -> Postgres: articles_tags: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` DELETE /api/profiles/{username}/follow handler -> Postgres: followers: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: users -> GET /api/articles handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` POST /api/profiles/{username}/follow handler -> Postgres: followers: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: tags -> GET /api/tags handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: articles -> GET /api/articles handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` DELETE /api/articles/{slug} handler -> Postgres: articles_tags: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: tags -> PUT /api/articles/{slug} handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` POST /api/users handler -> Postgres: users: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: users -> GET /api/articles/{slug}/comments handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: users -> GET /api/articles/feed handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` PUT /api/user handler -> Postgres: users: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: tags -> articles-controller: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` PUT /api/articles/{slug} handler -> Postgres: tags: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: favorites -> GET /api/articles/feed handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` POST /api/articles/{slug}/favorite handler -> Postgres: favorites: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: tags -> POST /api/articles handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: articles -> GET /api/articles/feed handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` POST /api/articles handler -> Postgres: tags: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: users -> POST /api/users/login handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` PUT /api/articles/{slug} handler -> Postgres: articles: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: comments -> GET /api/articles/{slug}/comments handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: users -> profiles-controller: authentication=unknown, encryption=unknown

## Inferred elements (dashed in diagrams)

- repository: koa-knex-realworld (confidence 0.5): no container, Kubernetes or IaC boundary covers these processes; the repository itself is used as the trust boundary
- Anonymous HTTP caller (confidence 0.9): 19 entry points are reachable from outside, 7 of them without a detected authentication control
- Insider with access to repository: koa-knex-realworld (confidence 0.8): one insider agent per trust boundary, placed inside it; it reaches 7 data store(s), holds 0 secret(s) and processes 0 data asset(s)
- Authenticated HTTP caller (confidence 0.9): 12 entry points require authentication; a holder of valid credentials is a distinct agent

## Gaps and questions

- `no_boundary_info` : no docker compose, Dockerfile, Kubernetes or Terraform descriptors were found; the repository is the only trust boundary
- `unresolved` src/lib/app.js: middleware 'jwt' is configured not to reject unauthenticated requests; it is not counted as an authn control
- `unknown_attribute` src/lib/server.js: Question: is TLS terminated in front of the HTTP listener of koa-knex-realworld? Inbound flows are marked encryption=unknown until answered.
- `unknown_attribute` src/controllers/comments-controller.js:32: Question: what is the authentication and encryption of the link to Postgres: followers?
- `unknown_attribute` src/controllers/articles-controller.js:385: Question: what is the authentication and encryption of the link to Postgres: articles?
- `unknown_attribute` src/controllers/articles-controller.js:316: Question: what is the authentication and encryption of the link to Postgres: articles_tags?
- `unknown_attribute` src/controllers/articles-controller.js:134: Question: what is the authentication and encryption of the link to Postgres: tags?
- `unknown_attribute` src/controllers/articles-controller.js:482: Question: what is the authentication and encryption of the link to Postgres: favorites?
- `unknown_attribute` src/controllers/comments-controller.js:71: Question: what is the authentication and encryption of the link to Postgres: comments?
- `unknown_attribute` src/middleware/user-middleware.js:6: Question: what is the authentication and encryption of the link to Postgres: users?
