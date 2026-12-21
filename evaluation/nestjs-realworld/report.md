# code2design report: nestjs-realworld

Commit `c1c2cc4e448b`, code2design 0.14.0, IR 0.4.

## Threat model status

Black Duck's five steps (scoping, data gathering, system model, attack model, risk analysis; single source, see docs/threat-modeling-alignment.md) and how far this run takes each.

| Step | Done by the tool | Left to the team |
|---|---|---|
| 1. Scoping | include **; exclude nothing; 0 elements marked out of scope | agree scope and depth with stakeholders; record it with `mark_out_of_scope` |
| 2. Data gathering | 19 source files, 0 deployment descriptors and 1 manifests produced facts | interviews, architecture documents, runtime configuration not in the repository |
| 3. System model | 34 processes, 5 data stores, 1 external entities, 1 trust boundaries, 56 flows; diagrams/dfd-*.mmd, diagrams/threat-model.mmd | review names, boundaries and anything listed under Gaps |
| 4. Attack model | 3 threat-agent groups, 2 assets, 21 entry points | add agents with motivation and capability, and assets code cannot show (`add_threat_agent`, `add_asset`) |
| 5. Risk analysis | not performed by the tool: 6 MISSING, 0 WEAK, 0 UNVERIFIED rows in traceability-matrix.md; 0 assessed by the team | rate likelihood and impact, decide mitigations, record decisions with `assess` |

## Scope

Analyzed `nestjs-realworld` at depth 2 (L0 context, L1 components, L2 handlers and modules). Include globs: **. Exclude globs: none.

## Inputs (data gathering)

What the model was built from. The logical view comes from source code; the deployment view from descriptors; overrides record human decisions.

| Input | Files | Examples |
|---|---|---|
| Source code (logical view) | 19 | src/app.controller.ts, src/app.module.ts, src/article/article.controller.ts, src/article/article.entity.ts ... |
| Deployment descriptors (deployment view) | 0 | - |
| Dependency manifests | 1 | package.json |
| Overrides (human decisions) | 0 | - |
| Source files read, nothing recognized | 16 | index.js, src/article/article.interface.ts, src/article/dto/create-article.dto.ts, src/article/dto/create-comment.ts ... |

## Coverage

| Language | Files parsed |
|---|---|
| javascript | 1 |
| typescript | 35 |
| (test files, not modelled) | 1 |

Detectors: config@0.5, js@0.5, nest@0.5, provided, synth@0.14.0

Facts: app 1, control 3, dependencies 1, entry_point 23, global_prefix 1, listener 1, module 1, router 6, schema 5, store_access 70, store_relation 1

## Model

| Collection | Count |
|---|---|
| processes | 34 |
| entities | 1 |
| stores | 5 |
| boundaries | 1 |
| flows | 56 |
| entry_points | 23 |
| controls | 3 |
| weaknesses | 9 |
| schemas | 5 |
| assets | 2 |
| threat_agents | 3 |
| gaps | 8 |

## Attack surface

Entry points are where a threat agent first touches the system; exit points are where data leaves it; dependencies are code the team did not write.

- **http**: 21 entry points, 9 without a detected authentication control (0 of them published outside the deployment); 2 infrastructure entry points (health, preflight, docs) not counted
- **listeners**: src/main.ts port 3000
- **exit points carrying sensitive data**: none detected
- **third-party dependencies**: 22 declared in package.json; those recognized as stores, SDKs or auth middleware appear in the model, the rest are unmodelled attack surface
- **weaknesses**: 9 info (see stride-table.md and findings.sarif)

### Third-party components

Code the team did not write. Roles come from the recognizers; packages with no role are not modelled. Vulnerability status is not looked up (use an SCA tool).

| Package | Declared version | Ecosystem | Manifest | Role in the model |
|---|---|---|---|---|
| @nestjs/common | ^7.0.5 | npm | package.json | - |
| @nestjs/core | ^7.0.5 | npm | package.json | - |
| @nestjs/microservices | ^7.0.5 | npm | package.json | - |
| @nestjs/platform-express | ^7.0.5 | npm | package.json | - |
| @nestjs/swagger | ^4.4.0 | npm | package.json | - |
| @nestjs/testing | ^7.0.5 | npm | package.json | - |
| @nestjs/typeorm | ^7.0.0 | npm | package.json | - |
| @nestjs/websockets | ^7.0.5 | npm | package.json | - |
| argon2 | ^0.26.2 | npm | package.json | - |
| class-transformer | ^0.2.3 | npm | package.json | - |
| class-validator | ^0.11.1 | npm | package.json | - |
| crypto | ^1.0.1 | npm | package.json | - |
| crypto-js | ^4.0.0 | npm | package.json | - |
| jsonwebtoken | ^8.5.1 | npm | package.json | - |
| mysql | ^2.18.1 | npm | package.json | - |
| passport-jwt | ^4.0.0 | npm | package.json | - |
| reflect-metadata | ^0.1.13 | npm | package.json | - |
| rxjs | ^6.5.5 | npm | package.json | - |
| slug | ^1.1.0 | npm | package.json | - |
| swagger-ui-express | ^4.1.4 | npm | package.json | - |
| typeorm | ^0.2.24 | npm | package.json | data store client (sql) |
| typescript | ^3.8.3 | npm | package.json | - |

### Entry points

| Entry point | Exposure | Controls (registration order) | Reaches |
|---|---|---|---|
| GET /api/tags | unknown | none | MySQL: tag |
| POST /api/articles/{slug}/favorite | unknown | AuthMiddleware | MySQL: comment, MySQL: user, MySQL: article |
| GET /api | unknown | none | - (may be incomplete, see below) |
| GET /api/articles | unknown | none | MySQL: user, MySQL: article |
| DELETE /api/articles/{slug}/favorite | unknown | AuthMiddleware | MySQL: comment, MySQL: user, MySQL: article |
| GET /api/user | unknown | AuthMiddleware | MySQL: user |
| DELETE /api/users/{slug} | unknown | none | MySQL: user |
| POST /api/users/login | unknown | none | MySQL: user |
| POST /api/profiles/{username}/follow | unknown | AuthMiddleware | MySQL: user, MySQL: follows |
| GET /api/articles/{slug}/comments | unknown | none | MySQL: comment, MySQL: article |
| GET /api/profiles/{username} | unknown | none | MySQL: user, MySQL: follows |
| GET /api/articles/{slug} | unknown | none | MySQL: comment, MySQL: article |
| GET /docs-json (infrastructure) (provided by @nestjs/swagger) | unknown | none | - |
| GET /docs (infrastructure) (provided by @nestjs/swagger) | unknown | none | - |
| PUT /api/user | unknown | AuthMiddleware | MySQL: user |
| DELETE /api/articles/{slug} | unknown | AuthMiddleware | MySQL: user, MySQL: article |
| POST /api/articles | unknown | AuthMiddleware | MySQL: user, MySQL: article |
| DELETE /api/articles/{slug}/comments/{id} | unknown | AuthMiddleware | MySQL: comment, MySQL: user, MySQL: article |
| POST /api/articles/{slug}/comments | unknown | AuthMiddleware | MySQL: comment, MySQL: user, MySQL: article |
| DELETE /api/profiles/{username}/follow | unknown | AuthMiddleware | MySQL: user, MySQL: follows |
| POST /api/users | unknown | none | MySQL: user |
| PUT /api/articles/{slug} | unknown | AuthMiddleware | MySQL: comment, MySQL: user, MySQL: article |
| GET /api/articles/feed | unknown | AuthMiddleware | MySQL: user, MySQL: article, MySQL: follows |

### Where reach may be incomplete

1 of 23 entry points pass through code the tool could not follow to the end. What they read, write or call there is missing from the model: check these places by hand. An entry point not listed here can still miss something the tool has no sign of (an ORM loading related rows, a framework hook that runs around the handler).

| Location | Call | Why | Entry points |
|---|---|---|---|
| src/app.controller.ts:5 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET /api |

### Weaknesses

| Severity | CWE | Weakness | Location |
|---|---|---|---|
| info | CWE-306 | no authentication control detected on GET /api/articles | src/article/article.controller.ts:24 |
| info | CWE-306 | no authentication control detected on POST /api/users/login | src/user/user.controller.ts:43 |
| info | CWE-306 | no authentication control detected on GET /api/tags | src/tag/tag.controller.ts:17 |
| info | CWE-306 | no authentication control detected on POST /api/users | src/user/user.controller.ts:32 |
| info | CWE-306 | no authentication control detected on GET /api/profiles/{username} | src/profile/profile.controller.ts:18 |
| info | CWE-306 | no authentication control detected on DELETE /api/users/{slug} | src/user/user.controller.ts:37 |
| info | CWE-306 | no authentication control detected on GET /api/articles/{slug} | src/article/article.controller.ts:38 |
| info | CWE-306 | no authentication control detected on GET /api | src/app.controller.ts:5 |
| info | CWE-306 | no authentication control detected on GET /api/articles/{slug}/comments | src/article/article.controller.ts:43 |

### External entities

| Entity | Kind | Host |
|---|---|---|
| HTTP client | system | - |

### Data stores

| Store | Technology | Data classes | Encryption at rest | Boundary |
|---|---|---|---|---|
| MySQL: comment | mysql | - | unknown | - |
| MySQL: tag | mysql | - | unknown | - |
| MySQL: user | mysql | credential, pii | unknown | - |
| MySQL: article | mysql | - | unknown | - |
| MySQL: follows | mysql | - | unknown | - |

## Diagrams

diagrams/dfd-l0.mmd, dfd-l1.mmd and threat-model.mmd; 5 L2 views (dfd-l2-*.mmd); 23 of 23 entry points have a sequence diagram (flow-*.mmd), chosen public and unauthenticated first, then by the stores and services they reach. Each DFD keeps at most 25 nodes and 40 edges: lower-weight elements are collapsed into nodes marked (+N) and omitted flows are counted in a note on the diagram; model.ir.json has everything.

## Lint

- **warning** `asset-without-control` Anonymous HTTP caller reaches Personal data (PII) with no control that stops it (row trace:juvqrkzocp)
- **warning** `asset-without-control` Authenticated HTTP caller reaches Personal data (PII) with no control that stops it (row trace:tmmg2jtr3b)
- **warning** `asset-without-control` Insider with access to repository: nestjs-realworld reaches Personal data (PII) with no control that stops it (row trace:onha3idmra)
- **warning** `asset-without-control` Anonymous HTTP caller reaches User credentials with no control that stops it (row trace:qmuqz3mvqz)
- **warning** `asset-without-control` Authenticated HTTP caller reaches User credentials with no control that stops it (row trace:gkomxoc5gi)
- **warning** `asset-without-control` Insider with access to repository: nestjs-realworld reaches User credentials with no control that stops it (row trace:sshoxvypi4)
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /docs-json handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> DELETE /api/users/{slug} handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /docs handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /api/profiles/{username} handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /api/users/login handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /api handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /api/articles/{slug} handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /api/articles/{slug}/comments handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /api/articles handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /api/tags handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /api/users handler
- **info** `black-hole-or-miracle` process GET /api handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /docs-json handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /docs handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process tag.service has only inputs; a detector may be missing
- **info** `unknown-link-attributes` user.service -> MySQL: user: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` MySQL: tag -> tag.service: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` MySQL: user -> user.service: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` MySQL: comment -> article.service: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` MySQL: follows -> article.service: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` MySQL: article -> article.service: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` profile.service -> MySQL: follows: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` MySQL: user -> article.service: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` article.service -> MySQL: comment: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` article.service -> MySQL: article: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` MySQL: follows -> profile.service: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` article.service -> MySQL: user: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` MySQL: user -> profile.service: authentication=unknown, encryption=unknown

## Inferred elements (dashed in diagrams)

- repository: nestjs-realworld (confidence 0.5): no container, Kubernetes or IaC boundary covers these processes; the repository itself is used as the trust boundary
- Anonymous HTTP caller (confidence 0.9): 21 entry points are reachable from outside, 9 of them without a detected authentication control
- Insider with access to repository: nestjs-realworld (confidence 0.8): one insider agent per trust boundary, placed inside it; it reaches 5 data store(s), holds 0 secret(s) and processes 2 data asset(s)
- Authenticated HTTP caller (confidence 0.9): 12 entry points require authentication; a holder of valid credentials is a distinct agent

## Gaps and questions

- `no_boundary_info` : no docker compose, Dockerfile, Kubernetes or Terraform descriptors were found; the repository is the only trust boundary
- `unknown_attribute` src/main.ts: Question: is TLS terminated in front of the HTTP listener of nestjs-realworld? Inbound flows are marked encryption=unknown until answered.
- `unknown_attribute` src/user/user.service.ts:68: Question: what is the authentication and encryption of the link to MySQL: user?
- `unknown_attribute` src/tag/tag.service.ts:14: Question: what is the authentication and encryption of the link to MySQL: tag?
- `unknown_attribute` src/article/article.service.ts:117: Question: what is the authentication and encryption of the link to MySQL: comment?
- `unknown_attribute` src/article/article.service.ts:67: Question: what is the authentication and encryption of the link to MySQL: follows?
- `unknown_attribute` src/article/article.service.ts:28: Question: what is the authentication and encryption of the link to MySQL: article?
- `unknown_attribute` src/user/user.entity.ts:6: Question: is MySQL: user encrypted at rest? It holds credential, pii.
