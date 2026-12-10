# code2design report: fastify-example

Commit `d87b6586d09d`, code2design 0.12.0, IR 0.4.

## Threat model status

Black Duck's five steps (scoping, data gathering, system model, attack model, risk analysis; single source, see docs/threat-modeling-alignment.md) and how far this run takes each.

| Step | Done by the tool | Left to the team |
|---|---|---|
| 1. Scoping | include **; exclude nothing; 0 elements marked out of scope | agree scope and depth with stakeholders; record it with `mark_out_of_scope` |
| 2. Data gathering | 12 source files, 1 deployment descriptors and 1 manifests produced facts | interviews, architecture documents, runtime configuration not in the repository |
| 3. System model | 28 processes, 2 data stores, 2 external entities, 2 trust boundaries, 29 flows; diagrams/dfd-*.mmd, diagrams/threat-model.mmd | review names, boundaries and anything listed under Gaps |
| 4. Attack model | 5 threat-agent groups, 1 assets, 10 entry points | add agents with motivation and capability, and assets code cannot show (`add_threat_agent`, `add_asset`) |
| 5. Risk analysis | not performed by the tool: 0 MISSING, 0 WEAK, 2 UNVERIFIED rows in traceability-matrix.md; 0 assessed by the team | rate likelihood and impact, decide mitigations, record decisions with `assess` |

## Scope

Analyzed `fastify-example` at depth 2 (L0 context, L1 components, L2 handlers and modules). Include globs: **. Exclude globs: none.

## Inputs (data gathering)

What the model was built from. The logical view comes from source code; the deployment view from descriptors; overrides record human decisions.

| Input | Files | Examples |
|---|---|---|
| Source code (logical view) | 12 | app.js, deploy-recipes/cloud-run/index.js, plugins/authorization.js, plugins/elasticsearch.js ... |
| Deployment descriptors (deployment view) | 1 | deploy-recipes/cloud-run/Dockerfile |
| Dependency manifests | 1 | package.json |
| Overrides (human decisions) | 0 | - |
| Source files read, nothing recognized | 6 | plugins/validUrl.js, rollup.config.js, routes/redirect/worker.cjs, scripts/keys-generator.js ... |

## Coverage

| Language | Files parsed |
|---|---|
| javascript | 23 |
| (test files, not modelled) | 5 |

Detectors: config@0.5, js@0.5, synth@0.12.0

Facts: app 1, boundary_hint 1, call_edge 2, control 8, dependencies 1, entry_point 17, listener 1, module 1, outbound_call 1, route_hook 1, router 10, router_mount 9, schema 4, store_access 13, weakness 1

## Model

| Collection | Count |
|---|---|
| processes | 28 |
| entities | 2 |
| stores | 2 |
| boundaries | 2 |
| flows | 29 |
| entry_points | 17 |
| controls | 4 |
| weaknesses | 6 |
| schemas | 4 |
| assets | 1 |
| threat_agents | 5 |
| gaps | 10 |

## Attack surface

Entry points are where a threat agent first touches the system; exit points are where data leaves it; dependencies are code the team did not write.

- **http**: 10 entry points, 5 without a detected authentication control (0 of them published outside the deployment); 7 infrastructure entry points (health, preflight, docs) not counted
- **listeners**: deploy-recipes/cloud-run/index.js port { port, address }
- **exit points carrying sensitive data**: none detected
- **third-party dependencies**: 23 declared in package.json; those recognized as stores, SDKs or auth middleware appear in the model, the rest are unmodelled attack surface
- **weaknesses**: 1 high, 5 info (see stride-table.md and findings.sarif)

### Third-party components

Code the team did not write. Roles come from the recognizers; packages with no role are not modelled. Vulnerability status is not looked up (use an SCA tool).

| Package | Declared version | Ecosystem | Manifest | Role in the model |
|---|---|---|---|---|
| @elastic/elasticsearch | ^8.5.0 | npm | package.json | data store client (elasticsearch) |
| @fastify/autoload | ^5.4.1 | npm | package.json | - |
| @fastify/cookie | ^8.3.0 | npm | package.json | - |
| @fastify/cors | ^8.1.1 | npm | package.json | - |
| @fastify/csrf-protection | ^6.0.0 | npm | package.json | - |
| @fastify/env | ^4.1.0 | npm | package.json | - |
| @fastify/helmet | ^10.0.2 | npm | package.json | - |
| @fastify/oauth2 | ^6.1.0 | npm | package.json | - |
| @fastify/rate-limit | ^7.5.0 | npm | package.json | - |
| @fastify/sensible | ^5.1.1 | npm | package.json | - |
| @fastify/static | ^6.5.0 | npm | package.json | - |
| @fastify/swagger | ^8.1.0 | npm | package.json | - |
| @fastify/swagger-ui | ^1.2.0 | npm | package.json | - |
| @fastify/under-pressure | ^8.1.0 | npm | package.json | - |
| desm | ^1.3.0 | npm | package.json | - |
| fastify | ^4.9.2 | npm | package.json | - |
| fastify-cli | ^5.5.1 | npm | package.json | - |
| fastify-piscina | ^4.0.0 | npm | package.json | - |
| fastify-plugin | ^4.3.0 | npm | package.json | - |
| fluent-json-schema | ^4.0.0 | npm | package.json | - |
| readable-stream | ^4.2.0 | npm | package.json | - |
| svelte | ^3.52.0 | npm | package.json | - |
| undici | ^5.12.0 | npm | package.json | external service client (api.github.com) |

### Entry points

| Entry point | Exposure | Controls (registration order) | Reaches |
|---|---|---|---|
| GET /documentation/* (infrastructure) (provided by @fastify/swagger-ui) | unknown | @fastify/cors | Elasticsearch: fastify-app-rate-limit |
| POST /_app/redirect | unknown | @fastify/cors, authorize, csrfProtection | api.github.com, Elasticsearch: fastify-app-shortened-url |
| GET /_app | unknown | @fastify/cors, @fastify/helmet | Elasticsearch: fastify-app-rate-limit |
| GET * | unknown | @fastify/cors | Elasticsearch: fastify-app-shortened-url, Elasticsearch: fastify-app-rate-limit |
| PUT /_app/redirect | unknown | @fastify/cors, authorize, csrfProtection | api.github.com, Elasticsearch: fastify-app-shortened-url |
| GET /documentation/initOAuth (infrastructure) (provided by @fastify/swagger-ui) | unknown | @fastify/cors | Elasticsearch: fastify-app-rate-limit |
| GET /_app/login/github/callback | unknown | @fastify/cors, @fastify/helmet | api.github.com, Elasticsearch: fastify-app-rate-limit |
| GET /_app/status (infrastructure) | unknown | @fastify/cors | Elasticsearch: fastify-app-rate-limit |
| GET /documentation/uiConfig (infrastructure) (provided by @fastify/swagger-ui) | unknown | @fastify/cors | Elasticsearch: fastify-app-rate-limit |
| DELETE /_app/redirect | unknown | @fastify/cors, authorize, csrfProtection | api.github.com, Elasticsearch: fastify-app-shortened-url |
| GET /documentation/json (infrastructure) (provided by @fastify/swagger-ui) | unknown | @fastify/cors | Elasticsearch: fastify-app-rate-limit |
| GET /documentation (infrastructure) (provided by @fastify/swagger-ui) | unknown | @fastify/cors | Elasticsearch: fastify-app-rate-limit |
| GET /_app/refresh | unknown | @fastify/cors, authorize | api.github.com, Elasticsearch: fastify-app-rate-limit |
| GET /documentation/yaml (infrastructure) (provided by @fastify/swagger-ui) | unknown | @fastify/cors | Elasticsearch: fastify-app-rate-limit |
| GET /_app/redirects | unknown | @fastify/cors, authorize, csrfProtection | api.github.com, Elasticsearch: fastify-app-shortened-url |
| GET /_app/public/* (provided by @fastify/static) | unknown | @fastify/cors, @fastify/helmet | Elasticsearch: fastify-app-rate-limit |
| GET /_app/login/github (provided by @fastify/oauth2) | unknown | @fastify/cors | Elasticsearch: fastify-app-rate-limit |

### Weaknesses

| Severity | CWE | Weakness | Location |
|---|---|---|---|
| high | CWE-295 | rejectUnauthorized: false | scripts/prepare-elasticsearch.js:15 |
| info | CWE-306 | no authentication control detected on GET * | routes/redirect/index.js:44 |
| info | CWE-306 | no authentication control detected on GET /_app/login/github/callback | routes/frontend.js:66 |
| info | CWE-306 | no authentication control detected on GET /_app | routes/frontend.js:100 |
| info | CWE-306 | no authentication control detected on GET /_app/public/* | routes/frontend.js:59 |
| info | CWE-306 | no authentication control detected on GET /_app/login/github | plugins/authorization.js:30 |

### External entities

| Entity | Kind | Host |
|---|---|---|
| api.github.com | system | api.github.com |
| HTTP client | system | - |

### Data stores

| Store | Technology | Data classes | Encryption at rest | Boundary |
|---|---|---|---|---|
| Elasticsearch: fastify-app-shortened-url | elasticsearch | - | unknown | - |
| Elasticsearch: fastify-app-rate-limit | elasticsearch | - | unknown | - |

## Diagrams

diagrams/dfd-l0.mmd, dfd-l1.mmd and threat-model.mmd; 2 L2 views (dfd-l2-*.mmd); 17 of 17 entry points have a sequence diagram (flow-*.mmd), chosen public and unauthenticated first, then by the stores and services they reach. Each DFD keeps at most 25 nodes and 40 edges: lower-weight elements are collapsed into nodes marked (+N) and omitted flows are counted in a note on the diagram; model.ir.json has everything.

## Lint

- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET * handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /documentation/* handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /documentation/uiConfig handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /_app/status handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /documentation handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /_app/public/* handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /documentation/yaml handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /_app handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /_app/login/github handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /documentation/json handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /_app/login/github/callback handler
- **warning** `unauthenticated-crossing` inbound flow crosses a boundary without authentication: HTTP client -> GET /documentation/initOAuth handler
- **warning** `weakness-tls-verification-disabled` CWE-295 rejectUnauthorized: false (scripts/prepare-elasticsearch.js:15)
- **info** `black-hole-or-miracle` process GET /documentation/uiConfig handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /_app handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /_app/status handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /documentation handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process rate-limit has only outputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /_app/refresh handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET * handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /_app/public/* handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /documentation/json handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /documentation/initOAuth handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /_app/login/github handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /documentation/yaml handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /_app/redirects handler has only inputs; a detector may be missing
- **info** `black-hole-or-miracle` process GET /documentation/* handler has only inputs; a detector may be missing
- **info** `unknown-link-attributes` DELETE /_app/redirect handler -> Elasticsearch: fastify-app-shortened-url: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` rate-limit -> Elasticsearch: fastify-app-rate-limit: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` POST /_app/redirect handler -> Elasticsearch: fastify-app-shortened-url: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` elasticsearch -> Elasticsearch: fastify-app-shortened-url: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Elasticsearch: fastify-app-shortened-url -> GET * handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` elasticsearch -> Elasticsearch: fastify-app-rate-limit: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Elasticsearch: fastify-app-rate-limit -> elasticsearch: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` authorization -> api.github.com: authentication=unknown, encryption=tls
- **info** `unknown-link-attributes` Elasticsearch: fastify-app-shortened-url -> elasticsearch: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Elasticsearch: fastify-app-shortened-url -> GET /_app/redirects handler: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` PUT /_app/redirect handler -> Elasticsearch: fastify-app-shortened-url: authentication=unknown, encryption=unknown

## Inferred elements (dashed in diagrams)

- repository: fastify-example (confidence 0.5): no container, Kubernetes or IaC boundary covers these processes; the repository itself is used as the trust boundary
- Compromised external service (confidence 0.7): each of the 1 outbound dependencies is a potentially hostile responder
- Insider with access to container: cloud-run (confidence 0.5): one insider agent per trust boundary, placed inside it; nothing sensitive was detected inside it, so its goals are generic
- Anonymous HTTP caller (confidence 0.9): 10 entry points are reachable from outside, 5 of them without a detected authentication control
- Insider with access to repository: fastify-example (confidence 0.8): one insider agent per trust boundary, placed inside it; it reaches 2 data store(s), holds 0 secret(s) and processes 0 data asset(s)
- Authenticated HTTP caller (confidence 0.9): 5 entry points require authentication; a holder of valid credentials is a distinct agent

## Gaps and questions

- `unresolved` plugins/authorization.js:30: router 'fastify' in plugins/authorization.js is not mounted from a detected application object; its routes are shown without a mount prefix
- `unresolved` plugins/swagger.js:48: router 'fastify' in plugins/swagger.js is not mounted from a detected application object; its routes are shown without a mount prefix
- `unresolved` routes/admin.js:31: router 'fastify' in routes/admin.js is not mounted from a detected application object; its routes are shown without a mount prefix
- `unresolved` routes/frontend.js:59: router 'fastify' in routes/frontend.js is not mounted from a detected application object; its routes are shown without a mount prefix
- `unresolved` routes/redirect/index.js:44: router 'fastify' in routes/redirect/index.js is not mounted from a detected application object; its routes are shown without a mount prefix
- `unresolved` routes/status.js:45: router 'fastify' in routes/status.js is not mounted from a detected application object; its routes are shown without a mount prefix
- `unknown_attribute` plugins/swagger.js: Question: is TLS terminated in front of the HTTP listener of fastify-example? Inbound flows are marked encryption=unknown until answered.
- `unknown_attribute` routes/admin.js:218: Question: what is the authentication and encryption of the link to Elasticsearch: fastify-app-shortened-url?
- `unknown_attribute` plugins/rate-limit.js:35: Question: what is the authentication and encryption of the link to Elasticsearch: fastify-app-rate-limit?
- `unknown_attribute` plugins/authorization.js:121: Question: what is the authentication of the link to api.github.com?
