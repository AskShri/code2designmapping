# code2design report: node-express-boilerplate

Commit `179ae84efec6`, code2design 0.12.0, IR 0.4.

## Threat model status

Black Duck's five steps (scoping, data gathering, system model, attack model, risk analysis; single source, see docs/threat-modeling-alignment.md) and how far this run takes each.

| Step | Done by the tool | Left to the team |
|---|---|---|
| 1. Scoping | include **; exclude nothing; 0 elements marked out of scope | agree scope and depth with stakeholders; record it with `mark_out_of_scope` |
| 2. Data gathering | 19 source files, 5 deployment descriptors and 1 manifests produced facts | interviews, architecture documents, runtime configuration not in the repository |
| 3. System model | 32 processes, 2 data stores, 2 external entities, 4 trust boundaries, 43 flows; diagrams/dfd-*.mmd, diagrams/threat-model.mmd | review names, boundaries and anything listed under Gaps |
| 4. Attack model | 4 threat-agent groups, 2 assets, 13 entry points | add agents with motivation and capability, and assets code cannot show (`add_threat_agent`, `add_asset`) |
| 5. Risk analysis | not performed by the tool: 9 MISSING, 0 WEAK, 0 UNVERIFIED rows in traceability-matrix.md; 0 assessed by the team | rate likelihood and impact, decide mitigations, record decisions with `assess` |

## Scope

Analyzed `node-express-boilerplate` at depth 2 (L0 context, L1 components, L2 handlers and modules). Include globs: **. Exclude globs: none.

## Inputs (data gathering)

What the model was built from. The logical view comes from source code; the deployment view from descriptors; overrides record human decisions.

| Input | Files | Examples |
|---|---|---|
| Source code (logical view) | 19 | src/app.js, src/config/config.js, src/config/passport.js, src/config/tokens.js ... |
| Deployment descriptors (deployment view) | 5 | Dockerfile, docker-compose.dev.yml, docker-compose.prod.yml, docker-compose.test.yml ... |
| Dependency manifests | 1 | package.json |
| Overrides (human decisions) | 0 | - |
| Source files read, nothing recognized | 20 | jest.config.js, src/config/logger.js, src/config/morgan.js, src/config/roles.js ... |

## Coverage

| Language | Files parsed |
|---|---|
| javascript | 49 |
| (test files, not modelled) | 10 |

Detectors: config@0.5, js@0.5, synth@0.12.0

Facts: app 1, auth_strategy 1, boundary_hint 7, control 25, declared_link 1, dependencies 1, entry_point 15, listener 1, module 1, outbound_call 6, route_hook 7, router 5, router_mount 4, schema 22, store_access 21, weakness 2

## Model

| Collection | Count |
|---|---|
| processes | 32 |
| entities | 2 |
| stores | 2 |
| boundaries | 4 |
| flows | 43 |
| entry_points | 15 |
| controls | 11 |
| weaknesses | 9 |
| schemas | 21 |
| assets | 2 |
| threat_agents | 5 |
| gaps | 8 |

## Attack surface

Entry points are where a threat agent first touches the system; exit points are where data leaves it; dependencies are code the team did not write.

- **http**: 13 entry points, 7 without a detected authentication control (7 of them published outside the deployment), 13 guarded by conditionally registered middleware; 2 infrastructure entry points (health, preflight, docs) not counted
- **listeners**: src/index.js port config.port
- **exit points carrying sensitive data**: SMTP mail relay
- **third-party dependencies**: 24 declared in package.json; those recognized as stores, SDKs or auth middleware appear in the model, the rest are unmodelled attack surface
- **weaknesses**: 1 high, 1 medium, 7 info (see stride-table.md and findings.sarif)

### Third-party components

Code the team did not write. Roles come from the recognizers; packages with no role are not modelled. Vulnerability status is not looked up (use an SCA tool).

| Package | Declared version | Ecosystem | Manifest | Role in the model |
|---|---|---|---|---|
| bcryptjs | ^2.4.3 | npm | package.json | - |
| compression | ^1.7.4 | npm | package.json | - |
| cors | ^2.8.5 | npm | package.json | - |
| cross-env | ^7.0.0 | npm | package.json | - |
| dotenv | ^10.0.0 | npm | package.json | - |
| express | ^4.17.1 | npm | package.json | - |
| express-mongo-sanitize | ^2.0.0 | npm | package.json | - |
| express-rate-limit | ^5.0.0 | npm | package.json | - |
| helmet | ^4.1.0 | npm | package.json | - |
| http-status | ^1.4.0 | npm | package.json | - |
| joi | ^17.3.0 | npm | package.json | - |
| jsonwebtoken | ^8.5.1 | npm | package.json | - |
| moment | ^2.24.0 | npm | package.json | - |
| mongoose | ^5.7.7 | npm | package.json | data store client (mongodb) |
| morgan | ^1.9.1 | npm | package.json | - |
| nodemailer | ^6.3.1 | npm | package.json | external service client (SMTP mail relay) |
| passport | ^0.4.0 | npm | package.json | - |
| passport-jwt | ^4.0.0 | npm | package.json | - |
| pm2 | ^5.1.0 | npm | package.json | - |
| swagger-jsdoc | ^6.0.8 | npm | package.json | - |
| swagger-ui-express | ^4.1.6 | npm | package.json | - |
| validator | ^13.0.0 | npm | package.json | - |
| winston | ^3.2.1 | npm | package.json | - |
| xss-clean | ^0.1.1 | npm | package.json | - |

### Entry points

| Entry point | Exposure | Controls (registration order) | Reaches |
|---|---|---|---|
| POST /v1/auth/logout | public | morgan.successHandler (conditional), morgan.errorHandler (conditional), helmet, xss, mongoSanitize, cors, authLimiter (conditional), validate | MongoDB: Token |
| POST /v1/auth/refresh-tokens | public | morgan.successHandler (conditional), morgan.errorHandler (conditional), helmet, xss, mongoSanitize, cors, authLimiter (conditional), validate | MongoDB: User, MongoDB: Token |
| GET /v1/users/{userId} | public | morgan.successHandler (conditional), morgan.errorHandler (conditional), helmet, xss, mongoSanitize, cors, auth, validate | MongoDB: User |
| GET /v1/users | public | morgan.successHandler (conditional), morgan.errorHandler (conditional), helmet, xss, mongoSanitize, cors, auth, validate | MongoDB: User |
| POST /v1/auth/reset-password | public | morgan.successHandler (conditional), morgan.errorHandler (conditional), helmet, xss, mongoSanitize, cors, authLimiter (conditional), validate | MongoDB: User, MongoDB: Token |
| POST /v1/auth/forgot-password | public | morgan.successHandler (conditional), morgan.errorHandler (conditional), helmet, xss, mongoSanitize, cors, authLimiter (conditional), validate | SMTP mail relay, MongoDB: User, MongoDB: Token |
| POST /v1/auth/login | public | morgan.successHandler (conditional), morgan.errorHandler (conditional), helmet, xss, mongoSanitize, cors, authLimiter (conditional), validate | MongoDB: User, MongoDB: Token |
| OPTIONS * (infrastructure) | public | morgan.successHandler (conditional), morgan.errorHandler (conditional), helmet, xss, mongoSanitize, cors | - |
| POST /v1/auth/send-verification-email | public | morgan.successHandler (conditional), morgan.errorHandler (conditional), helmet, xss, mongoSanitize, cors, authLimiter (conditional), auth | SMTP mail relay, MongoDB: User, MongoDB: Token |
| POST /v1/auth/register | public | morgan.successHandler (conditional), morgan.errorHandler (conditional), helmet, xss, mongoSanitize, cors, authLimiter (conditional), validate | MongoDB: User, MongoDB: Token |
| POST /v1/users | public | morgan.successHandler (conditional), morgan.errorHandler (conditional), helmet, xss, mongoSanitize, cors, auth, validate | MongoDB: User |
| GET /v1/docs (infrastructure) | public | morgan.successHandler (conditional), morgan.errorHandler (conditional), helmet, xss, mongoSanitize, cors | - |
| DELETE /v1/users/{userId} | public | morgan.successHandler (conditional), morgan.errorHandler (conditional), helmet, xss, mongoSanitize, cors, auth, validate | MongoDB: User |
| POST /v1/auth/verify-email | public | morgan.successHandler (conditional), morgan.errorHandler (conditional), helmet, xss, mongoSanitize, cors, authLimiter (conditional), validate | MongoDB: User, MongoDB: Token |
| PATCH /v1/users/{userId} | public | morgan.successHandler (conditional), morgan.errorHandler (conditional), helmet, xss, mongoSanitize, cors, auth, validate | MongoDB: User |

### Weaknesses

| Severity | CWE | Weakness | Location |
|---|---|---|---|
| high | CWE-798 | hard-coded RESET_PASSWORD literal | src/config/tokens.js:4 |
| medium | CWE-942 | cors() with default or wildcard origin | src/app.js:41 |
| info | CWE-306 | no authentication control detected on POST /v1/auth/logout | src/routes/v1/auth.route.js:11 |
| info | CWE-306 | no authentication control detected on POST /v1/auth/register | src/routes/v1/auth.route.js:9 |
| info | CWE-306 | no authentication control detected on POST /v1/auth/refresh-tokens | src/routes/v1/auth.route.js:12 |
| info | CWE-306 | no authentication control detected on POST /v1/auth/forgot-password | src/routes/v1/auth.route.js:13 |
| info | CWE-306 | no authentication control detected on POST /v1/auth/login | src/routes/v1/auth.route.js:10 |
| info | CWE-306 | no authentication control detected on POST /v1/auth/verify-email | src/routes/v1/auth.route.js:16 |
| info | CWE-306 | no authentication control detected on POST /v1/auth/reset-password | src/routes/v1/auth.route.js:14 |

### External entities

| Entity | Kind | Host |
|---|---|---|
| SMTP mail relay | system | - |
| HTTP client | system | - |

### Data stores

| Store | Technology | Data classes | Encryption at rest | Boundary |
|---|---|---|---|---|
| MongoDB: User | mongodb | credential, pii | unknown | container: mongodb, network: node-network |
| MongoDB: Token | mongodb | credential | unknown | container: mongodb, network: node-network |

## Diagrams

diagrams/dfd-l0.mmd, dfd-l1.mmd and threat-model.mmd; 3 L2 views (dfd-l2-*.mmd); 15 of 15 entry points have a sequence diagram (flow-*.mmd), chosen public and unauthenticated first, then by the stores and services they reach. Each DFD keeps at most 25 nodes and 40 edges: lower-weight elements are collapsed into nodes marked (+N) and omitted flows are counted in a note on the diagram; model.ir.json has everything.

## Lint

- **warning** `asset-without-control` Anonymous HTTP caller reaches Personal data (PII) with no control that stops it (row trace:juvqrkzocp)
- **warning** `asset-without-control` Authenticated HTTP caller reaches Personal data (PII) with no control that stops it (row trace:tmmg2jtr3b)
- **warning** `asset-without-control` Compromised external service reaches Personal data (PII) with no control that stops it (row trace:4f7aofhhmu)
- **warning** `asset-without-control` Insider with access to container: node-app reaches Personal data (PII) with no control that stops it (row trace:wrmne7oqbc)
- **warning** `asset-without-control` Anonymous HTTP caller reaches User credentials with no control that stops it (row trace:qmuqz3mvqz)
- **warning** `asset-without-control` Authenticated HTTP caller reaches User credentials with no control that stops it (row trace:gkomxoc5gi)
- **warning** `asset-without-control` Insider with access to container: node-app reaches User credentials with no control that stops it (row trace:kcw6trcxw2)
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /v1/docs handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /v1/auth/logout handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /v1/auth/verify-email handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /v1/auth/register handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /v1/auth/refresh-tokens handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> OPTIONS * handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /v1/auth/reset-password handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /v1/auth/forgot-password handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> POST /v1/auth/login handler
- **warning** `weakness-permissive-cors` CWE-942 cors() with default or wildcard origin (src/app.js:41)
- **warning** `weakness-plaintext-credentials` CWE-798 hard-coded RESET_PASSWORD literal (src/config/tokens.js:4)
- **info** `black-hole-or-miracle` process passport has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process OPTIONS * handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /v1/docs handler has only inputs; a detector may be missing
- **info** `unknown-link-attributes` MongoDB: User -> user.service: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` MongoDB: Token -> token.service: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` token.service -> MongoDB: Token: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` auth.service -> MongoDB: Token: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` MongoDB: Token -> auth.service: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` user.service -> MongoDB: User: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` MongoDB: User -> passport: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` email.service -> SMTP mail relay: authentication=unknown, encryption=unknown

## Inferred elements (dashed in diagrams)

- Internet (confidence 0.8): 15 entry points are published outside the deployment (compose ports, LoadBalancer, NodePort or Ingress); their callers are placed in the Internet zone
- Compromised external service (confidence 0.7): each of the 1 outbound dependencies is a potentially hostile responder
- Anonymous HTTP caller (confidence 0.9): 13 entry points are reachable from outside, 7 of them without a detected authentication control
- Insider with access to container: node-app (confidence 0.8): one insider agent per trust boundary, placed inside it; it reaches 2 data store(s), holds 0 secret(s) and processes 2 data asset(s)
- Insider with access to network: node-network (confidence 0.8): one insider agent per trust boundary, placed inside it; it reaches 2 data store(s), holds 0 secret(s) and processes 2 data asset(s)
- Authenticated HTTP caller (confidence 0.9): 6 entry points require authentication; a holder of valid credentials is a distinct agent

## Gaps and questions

- `unresolved` src/app.js:42: the handler 'cors' of OPTIONS * in src/app.js could not be resolved; what it reaches is not modelled
- `unresolved` src/routes/v1/docs.route.js:14: the handler 'specs' of GET /v1/docs in src/routes/v1/docs.route.js could not be resolved; what it reaches is not modelled
- `unknown_attribute` src/index.js: Question: is TLS terminated in front of the HTTP listener of node-app? Inbound flows are marked encryption=unknown until answered.
- `unknown_attribute` src/services/user.service.js:27: Question: what is the authentication and encryption of the link to MongoDB: User?
- `unknown_attribute` src/services/token.service.js:56: Question: what is the authentication and encryption of the link to MongoDB: Token?
- `unknown_attribute` src/services/email.service.js:5: Question: what is the authentication and encryption of the link to SMTP mail relay?
- `unknown_attribute` src/models/user.model.js:89: Question: is MongoDB: User encrypted at rest? It holds credential, pii.
- `unknown_attribute` src/models/token.model.js:42: Question: is MongoDB: Token encrypted at rest? It holds credential.
