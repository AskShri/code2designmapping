# code2design report: node-express-realworld

Commit `30b68e1e8814`, code2design 0.15.0, IR 0.4.

## Threat model status

Black Duck's five steps (scoping, data gathering, system model, attack model, risk analysis; single source, see docs/threat-modeling-alignment.md) and how far this run takes each.

| Step | Done by the tool | Left to the team |
|---|---|---|
| 1. Scoping | include **; exclude nothing; 0 elements marked out of scope | agree scope and depth with stakeholders; record it with `mark_out_of_scope` |
| 2. Data gathering | 14 source files, 1 deployment descriptors and 1 manifests produced facts | interviews, architecture documents, runtime configuration not in the repository |
| 3. System model | 31 processes, 4 data stores, 1 external entities, 1 trust boundaries, 48 flows; diagrams/dfd-*.mmd, diagrams/threat-model.mmd | review names, boundaries and anything listed under Gaps |
| 4. Attack model | 3 threat-agent groups, 3 assets, 20 entry points | add agents with motivation and capability, and assets code cannot show (`add_threat_agent`, `add_asset`) |
| 5. Risk analysis | not performed by the tool: 6 MISSING, 0 WEAK, 0 UNVERIFIED rows in traceability-matrix.md; 0 assessed by the team | rate likelihood and impact, decide mitigations, record decisions with `assess` |

## Scope

Analyzed `node-express-realworld` at depth 2 (L0 context, L1 components, L2 handlers and modules). Include globs: **. Exclude globs: none.

## Inputs (data gathering)

What the model was built from. The logical view comes from source code; the deployment view from descriptors; overrides record human decisions.

| Input | Files | Examples |
|---|---|---|
| Source code (logical view) | 14 | src/app/routes/article/article.controller.ts, src/app/routes/article/article.service.ts, src/app/routes/auth/auth.controller.ts, src/app/routes/auth/auth.service.ts ... |
| Deployment descriptors (deployment view) | 1 | Dockerfile |
| Dependency manifests | 1 | package.json |
| Overrides (human decisions) | 0 | - |
| Source files read, nothing recognized | 13 | jest.config.ts, jest.preset.js, src/app/models/http-exception.model.ts, src/app/routes/article/article.mapper.ts ... |

## Coverage

| Language | Files parsed |
|---|---|
| javascript | 1 |
| typescript | 37 |
| (test files, not modelled) | 11 |

Detectors: config@0.5, js@0.5, synth@0.15.0

Facts: app 1, boundary_hint 1, config_value 2, control 13, dependencies 1, entry_point 20, listener 1, module 1, router 7, router_mount 6, schema 12, store_access 36, weakness 1

## Model

| Collection | Count |
|---|---|
| processes | 31 |
| entities | 1 |
| stores | 4 |
| boundaries | 1 |
| flows | 48 |
| entry_points | 20 |
| controls | 4 |
| weaknesses | 9 |
| schemas | 11 |
| assets | 3 |
| threat_agents | 3 |
| gaps | 6 |

## Attack surface

Entry points are where a threat agent first touches the system; exit points are where data leaves it; dependencies are code the team did not write.

- **http**: 20 entry points, 8 without a detected authentication control (0 of them published outside the deployment)
- **listeners**: src/main.ts port PORT
- **exit points carrying sensitive data**: none detected
- **third-party dependencies**: 11 declared in package.json; those recognized as stores, SDKs or auth middleware appear in the model, the rest are unmodelled attack surface
- **weaknesses**: 1 medium, 8 info (see stride-table.md and findings.sarif)

### Third-party components

Code the team did not write. Roles come from the recognizers; packages with no role are not modelled. Vulnerability status is not looked up (use an SCA tool).

| Package | Declared version | Ecosystem | Manifest | Role in the model |
|---|---|---|---|---|
| @ngneat/falso | ^7.1.1 | npm | package.json | - |
| @prisma/client | ^4.16.1 | npm | package.json | data store client (sql) |
| axios | ^1.0.0 | npm | package.json | - |
| bcryptjs | ^2.4.3 | npm | package.json | - |
| body-parser | ^1.20.2 | npm | package.json | - |
| cors | ^2.8.5 | npm | package.json | - |
| express | ~4.18.1 | npm | package.json | - |
| express-jwt | ^8.4.1 | npm | package.json | - |
| jsonwebtoken | ^9.0.2 | npm | package.json | - |
| slugify | ^1.6.0 | npm | package.json | - |
| tslib | ^2.3.0 | npm | package.json | - |

### Entry points

| Entry point | Exposure | Controls (registration order) | Reaches |
|---|---|---|---|
| GET /api/tags | unknown | cors | Postgres: Tag |
| POST /api/articles/{slug}/favorite | unknown | cors, auth.required | Postgres: Article |
| GET /api/articles | unknown | cors | Postgres: Article |
| DELETE /api/articles/{slug}/favorite | unknown | cors, auth.required | Postgres: Article |
| GET /api/user | unknown | cors, auth.required | Postgres: User |
| POST /api/users/login | unknown | cors | Postgres: User |
| POST /api/profiles/{username}/follow | unknown | cors, auth.required | Postgres: User |
| GET /api/articles/{slug}/comments | unknown | cors | Postgres: Article |
| GET / | unknown | cors | - (may be incomplete, see below) |
| GET /api/profiles/{username} | unknown | cors | Postgres: User |
| GET /api/articles/{slug} | unknown | cors | Postgres: Article |
| PUT /api/user | unknown | cors, auth.required | Postgres: User |
| DELETE /api/articles/{slug} | unknown | cors, auth.required | Postgres: Article |
| POST /api/articles | unknown | cors, auth.required | Postgres: Article |
| DELETE /api/articles/{slug}/comments/{id} | unknown | cors, auth.required | Postgres: Comment |
| POST /api/articles/{slug}/comments | unknown | cors, auth.required | Postgres: Comment, Postgres: Article |
| DELETE /api/profiles/{username}/follow | unknown | cors, auth.required | Postgres: User |
| POST /api/users | unknown | cors | Postgres: User |
| PUT /api/articles/{slug} | unknown | cors, auth.required | Postgres: Article |
| GET /api/articles/feed | unknown | cors, auth.required | Postgres: Article |

### Where reach may be incomplete

1 of 20 entry points pass through code the tool could not follow to the end. What they read, write or call there is missing from the model: check these places by hand. An entry point not listed here can still miss something the tool has no sign of (an ORM loading related rows, a framework hook that runs around the handler).

| Location | Call | Why | Entry points |
|---|---|---|---|
| src/main.ts:21 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET / |

### Weaknesses

| Severity | CWE | Weakness | Location |
|---|---|---|---|
| medium | CWE-942 | cors() with default or wildcard origin | src/main.ts:13 |
| info | CWE-306 | no authentication control detected on GET / | src/main.ts:21 |
| info | CWE-306 | no authentication control detected on GET /api/articles | src/app/routes/article/article.controller.ts:30 |
| info | CWE-306 | no authentication control detected on POST /api/users/login | src/app/routes/auth/auth.controller.ts:30 |
| info | CWE-306 | no authentication control detected on GET /api/tags | src/app/routes/tag/tag.controller.ts:13 |
| info | CWE-306 | no authentication control detected on POST /api/users | src/app/routes/auth/auth.controller.ts:14 |
| info | CWE-306 | no authentication control detected on GET /api/profiles/{username} | src/app/routes/profile/profile.controller.ts:14 |
| info | CWE-306 | no authentication control detected on GET /api/articles/{slug} | src/app/routes/article/article.controller.ts:87 |
| info | CWE-306 | no authentication control detected on GET /api/articles/{slug}/comments | src/app/routes/article/article.controller.ts:149 |

### External entities

| Entity | Kind | Host |
|---|---|---|
| HTTP client | system | - |

### Data stores

| Store | Technology | Data classes | Encryption at rest | Boundary |
|---|---|---|---|---|
| Postgres: Comment | postgres | - | unknown | - |
| Postgres: Tag | postgres | - | unknown | - |
| Postgres: User | postgres | credential, pii | unknown | - |
| Postgres: Article | postgres | - | unknown | - |

## Diagrams

diagrams/dfd-l0.mmd, dfd-l1.mmd and threat-model.mmd; 2 L2 views (dfd-l2-*.mmd); 20 of 20 entry points have a sequence diagram (flow-*.mmd), chosen public and unauthenticated first, then by the stores and services they reach. Each DFD keeps at most 25 nodes and 40 edges: lower-weight elements are collapsed into nodes marked (+N) and omitted flows are counted in a note on the diagram; model.ir.json has everything.

## Lint

- **warning** `asset-without-control` Anonymous HTTP caller reaches Personal data (PII) with no control that stops it (row trace:juvqrkzocp)
- **warning** `asset-without-control` Authenticated HTTP caller reaches Personal data (PII) with no control that stops it (row trace:tmmg2jtr3b)
- **warning** `asset-without-control` Insider with access to container: app reaches Personal data (PII) with no control that stops it (row trace:qaupbvqd5f)
- **warning** `asset-without-control` Anonymous HTTP caller reaches User credentials with no control that stops it (row trace:qmuqz3mvqz)
- **warning** `asset-without-control` Authenticated HTTP caller reaches User credentials with no control that stops it (row trace:gkomxoc5gi)
- **warning** `asset-without-control` Insider with access to container: app reaches User credentials with no control that stops it (row trace:ij2nl2etwo)
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /api/users handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /api/articles/{slug} handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /api/profiles/{username} handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /api/users/login handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /api/articles handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /api/articles/{slug}/comments handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET / handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /api/tags handler
- **warning** `weakness-permissive-cors` CWE-942 cors() with default or wildcard origin (src/main.ts:13)
- **info** `black-hole-or-miracle` process GET / handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process tag.service has only inputs; a detector may be missing
- **info** `unknown-link-attributes` article.service -> Postgres: Comment: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: User -> profile.service: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` profile.service -> Postgres: User: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: Comment -> article.service: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: Article -> article.service: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` auth.service -> Postgres: User: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: Tag -> tag.service: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: User -> auth.service: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` article.service -> Postgres: Article: authentication=unknown, encryption=unknown

## Inferred elements (dashed in diagrams)

- Anonymous HTTP caller (confidence 0.9): 20 entry points are reachable from outside, 8 of them without a detected authentication control
- Authenticated HTTP caller (confidence 0.9): 12 entry points require authentication; a holder of valid credentials is a distinct agent
- Insider with access to container: app (confidence 0.8): one insider agent per trust boundary, placed inside it; it reaches 4 data store(s), holds 1 secret(s) and processes 2 data asset(s)

## Gaps and questions

- `unknown_attribute` src/main.ts: Question: is TLS terminated in front of the HTTP listener of app? Inbound flows are marked encryption=unknown until answered.
- `unknown_attribute` src/app/routes/article/article.service.ts:487: Question: what is the authentication and encryption of the link to Postgres: Comment?
- `unknown_attribute` src/app/routes/profile/profile.service.ts:6: Question: what is the authentication and encryption of the link to Postgres: User?
- `unknown_attribute` src/app/routes/article/article.service.ts:71: Question: what is the authentication and encryption of the link to Postgres: Article?
- `unknown_attribute` src/app/routes/tag/tag.service.ts:16: Question: what is the authentication and encryption of the link to Postgres: Tag?
- `unknown_attribute` src/prisma/schema.prisma:43: Question: is Postgres: User encrypted at rest? It holds credential, pii.
