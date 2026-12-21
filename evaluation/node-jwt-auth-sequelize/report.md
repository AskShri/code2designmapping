# code2design report: node-jwt-auth-sequelize

Commit `6aa349e1df06`, code2design 0.14.0, IR 0.4.

## Threat model status

Black Duck's five steps (scoping, data gathering, system model, attack model, risk analysis; single source, see docs/threat-modeling-alignment.md) and how far this run takes each.

| Step | Done by the tool | Left to the team |
|---|---|---|
| 1. Scoping | include **; exclude nothing; 0 elements marked out of scope | agree scope and depth with stakeholders; record it with `mark_out_of_scope` |
| 2. Data gathering | 11 source files, 0 deployment descriptors and 1 manifests produced facts | interviews, architecture documents, runtime configuration not in the repository |
| 3. System model | 17 processes, 3 data stores, 1 external entities, 1 trust boundaries, 18 flows; diagrams/dfd-*.mmd, diagrams/threat-model.mmd | review names, boundaries and anything listed under Gaps |
| 4. Attack model | 3 threat-agent groups, 3 assets, 7 entry points | add agents with motivation and capability, and assets code cannot show (`add_threat_agent`, `add_asset`) |
| 5. Risk analysis | not performed by the tool: 6 MISSING, 0 WEAK, 2 UNVERIFIED rows in traceability-matrix.md; 0 assessed by the team | rate likelihood and impact, decide mitigations, record decisions with `assess` |

## Scope

Analyzed `node-jwt-auth-sequelize` at depth 2 (L0 context, L1 components, L2 handlers and modules). Include globs: **. Exclude globs: none.

## Inputs (data gathering)

What the model was built from. The logical view comes from source code; the deployment view from descriptors; overrides record human decisions.

| Input | Files | Examples |
|---|---|---|
| Source code (logical view) | 11 | app/config/auth.config.js, app/config/db.config.js, app/controllers/auth.controller.js, app/middleware/authJwt.js ... |
| Deployment descriptors (deployment view) | 0 | - |
| Dependency manifests | 1 | package.json |
| Overrides (human decisions) | 0 | - |
| Source files read, nothing recognized | 2 | app/controllers/user.controller.js, app/middleware/index.js |

## Coverage

| Language | Files parsed |
|---|---|
| javascript | 13 |
| (test files, not modelled) | 0 |

Detectors: config@0.5, js@0.5, synth@0.14.0

Facts: app 1, control 7, dependencies 1, entry_point 7, listener 1, module 1, router 3, router_mount 2, schema 13, store_access 26, weakness 2

## Model

| Collection | Count |
|---|---|
| processes | 17 |
| entities | 1 |
| stores | 3 |
| boundaries | 1 |
| flows | 18 |
| entry_points | 7 |
| controls | 5 |
| weaknesses | 6 |
| schemas | 4 |
| assets | 3 |
| threat_agents | 3 |
| gaps | 7 |

## Attack surface

Entry points are where a threat agent first touches the system; exit points are where data leaves it; dependencies are code the team did not write.

- **http**: 7 entry points, 4 without a detected authentication control (0 of them published outside the deployment)
- **listeners**: server.js port PORT
- **exit points carrying sensitive data**: none detected
- **third-party dependencies**: 6 declared in package.json; those recognized as stores, SDKs or auth middleware appear in the model, the rest are unmodelled attack surface
- **weaknesses**: 2 high, 4 info (see stride-table.md and findings.sarif)

### Third-party components

Code the team did not write. Roles come from the recognizers; packages with no role are not modelled. Vulnerability status is not looked up (use an SCA tool).

| Package | Declared version | Ecosystem | Manifest | Role in the model |
|---|---|---|---|---|
| bcryptjs | ^2.4.3 | npm | package.json | - |
| cors | ^2.8.5 | npm | package.json | - |
| express | ^4.18.2 | npm | package.json | - |
| jsonwebtoken | ^9.0.0 | npm | package.json | - |
| mysql2 | ^2.3.3 | npm | package.json | - |
| sequelize | ^6.32.1 | npm | package.json | data store client (sql) |

### Entry points

| Entry point | Exposure | Controls (registration order) | Reaches |
|---|---|---|---|
| POST /api/auth/signup | unknown | cors, verifySignUp.checkRolesExisted | MySQL: user_roles, MySQL: users, MySQL: roles |
| GET /api/test/user | unknown | cors, authJwt.verifyToken | - (may be incomplete, see below) |
| GET /api/test/admin | unknown | cors, authJwt.verifyToken, authJwt.isAdmin | MySQL: user_roles, MySQL: users, MySQL: roles |
| GET / | unknown | cors | - (may be incomplete, see below) |
| POST /api/auth/signin | unknown | cors | MySQL: user_roles, MySQL: users, MySQL: roles |
| GET /api/test/all | unknown | cors | - (may be incomplete, see below) |
| GET /api/test/mod | unknown | cors, authJwt.verifyToken, authJwt.isModerator | MySQL: user_roles, MySQL: users, MySQL: roles |

### Where reach may be incomplete

3 of 7 entry points pass through code the tool could not follow to the end. What they read, write or call there is missing from the model: check these places by hand. An entry point not listed here can still miss something the tool has no sign of (an ORM loading related rows, a framework hook that runs around the handler).

| Location | Call | Why | Entry points |
|---|---|---|---|
| app/routes/user.routes.js:13 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET /api/test/all |
| app/routes/user.routes.js:15 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET /api/test/user |
| server.js:30 | - | this entry point reaches no store, service or external system, though the application has data stores: if it should read or write data, the tool lost the path (a framework hook, a serializer or an ORM relation) | GET / |

### Weaknesses

| Severity | CWE | Weakness | Location |
|---|---|---|---|
| high | CWE-798 | hard-coded secret literal | app/config/auth.config.js:2 |
| high | CWE-798 | hard-coded PASSWORD literal | app/config/db.config.js:4 |
| info | CWE-306 | no authentication control detected on GET /api/test/all | app/routes/user.routes.js:13 |
| info | CWE-306 | no authentication control detected on POST /api/auth/signup | app/routes/auth.routes.js:13 |
| info | CWE-306 | no authentication control detected on GET / | server.js:30 |
| info | CWE-306 | no authentication control detected on POST /api/auth/signin | app/routes/auth.routes.js:22 |

### External entities

| Entity | Kind | Host |
|---|---|---|
| HTTP client | system | - |

### Data stores

| Store | Technology | Data classes | Encryption at rest | Boundary |
|---|---|---|---|---|
| MySQL: user_roles | mysql | credential, pii | unknown | - |
| MySQL: users | mysql | credential, pii | unknown | - |
| MySQL: roles | mysql | - | unknown | - |

## Diagrams

diagrams/dfd-l0.mmd, dfd-l1.mmd and threat-model.mmd; 3 L2 views (dfd-l2-*.mmd); 7 of 7 entry points have a sequence diagram (flow-*.mmd), chosen public and unauthenticated first, then by the stores and services they reach. Each DFD keeps at most 25 nodes and 40 edges: lower-weight elements are collapsed into nodes marked (+N) and omitted flows are counted in a note on the diagram; model.ir.json has everything.

## Lint

- **warning** `asset-without-control` Anonymous HTTP caller reaches Personal data (PII) with no control that stops it (row trace:juvqrkzocp)
- **warning** `asset-without-control` Authenticated HTTP caller reaches Personal data (PII) with no control that stops it (row trace:tmmg2jtr3b)
- **warning** `asset-without-control` Insider with access to repository: node-jwt-auth-sequelize reaches Personal data (PII) with no control that stops it (row trace:onha3idmra)
- **warning** `asset-without-control` Anonymous HTTP caller reaches User credentials with no control that stops it (row trace:qmuqz3mvqz)
- **warning** `asset-without-control` Authenticated HTTP caller reaches User credentials with no control that stops it (row trace:gkomxoc5gi)
- **warning** `asset-without-control` Insider with access to repository: node-jwt-auth-sequelize reaches User credentials with no control that stops it (row trace:sshoxvypi4)
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /api/auth/signin handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET / handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /api/auth/signup handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /api/test/all handler
- **warning** `weakness-plaintext-credentials` CWE-798 hard-coded secret literal (app/config/auth.config.js:2)
- **warning** `weakness-plaintext-credentials` CWE-798 hard-coded PASSWORD literal (app/config/db.config.js:4)
- **info** `black-hole-or-miracle` process GET /api/test/mod handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET / handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /api/test/admin handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process authJwt has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /api/test/user handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process server has only outputs; a detector may be missing
- **info** `black-hole-or-miracle` process verifySignUp has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process POST /api/auth/signin handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /api/test/all handler has only inputs; a detector may be missing
- **info** `unknown-link-attributes` MySQL: roles -> POST /api/auth/signup handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` MySQL: users -> verifySignUp: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` POST /api/auth/signup handler -> MySQL: users: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` POST /api/auth/signup handler -> MySQL: user_roles: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` MySQL: roles -> POST /api/auth/signin handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` MySQL: user_roles -> authJwt: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` MySQL: user_roles -> POST /api/auth/signin handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` server -> MySQL: roles: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` MySQL: users -> POST /api/auth/signin handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` MySQL: roles -> authJwt: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` MySQL: users -> authJwt: authentication=unknown, encryption=unknown

## Inferred elements (dashed in diagrams)

- repository: node-jwt-auth-sequelize (confidence 0.5): no container, Kubernetes or IaC boundary covers these processes; the repository itself is used as the trust boundary
- Anonymous HTTP caller (confidence 0.9): 7 entry points are reachable from outside, 4 of them without a detected authentication control
- Insider with access to repository: node-jwt-auth-sequelize (confidence 0.8): one insider agent per trust boundary, placed inside it; it reaches 3 data store(s), holds 0 secret(s) and processes 2 data asset(s)
- Authenticated HTTP caller (confidence 0.9): 3 entry points require authentication; a holder of valid credentials is a distinct agent

## Gaps and questions

- `no_boundary_info` : no docker compose, Dockerfile, Kubernetes or Terraform descriptors were found; the repository is the only trust boundary
- `unknown_attribute` server.js: Question: is TLS terminated in front of the HTTP listener of node-jwt-auth-sequelize? Inbound flows are marked encryption=unknown until answered.
- `unknown_attribute` app/controllers/auth.controller.js:20: Question: what is the authentication and encryption of the link to MySQL: roles?
- `unknown_attribute` app/middleware/verifySignUp.js:7: Question: what is the authentication and encryption of the link to MySQL: users?
- `unknown_attribute` app/controllers/auth.controller.js:27: Question: what is the authentication and encryption of the link to MySQL: user_roles?
- `unknown_attribute` app/controllers/auth.controller.js:27: Question: is MySQL: user_roles encrypted at rest? It holds credential, pii.
- `unknown_attribute` app/models/user.model.js:2: Question: is MySQL: users encrypted at rest? It holds credential, pii.
