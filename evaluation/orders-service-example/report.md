# code2design report: orders-service-example

Commit `24d7ae35ccec`, code2design 0.10.0, IR 0.4.

## Threat model status

Black Duck's five steps (scoping, data gathering, system model, attack model, risk analysis; single source, see docs/threat-modeling-alignment.md) and how far this run takes each.

| Step | Done by the tool | Left to the team |
|---|---|---|
| 1. Scoping | include **; exclude nothing; 0 elements marked out of scope | agree scope and depth with stakeholders; record it with `mark_out_of_scope` |
| 2. Data gathering | 6 source files, 2 deployment descriptors and 1 manifests produced facts | interviews, architecture documents, runtime configuration not in the repository |
| 3. System model | 9 processes, 2 data stores, 2 external entities, 4 trust boundaries, 10 flows; diagrams/dfd-*.mmd, diagrams/threat-model.mmd | review names, boundaries and anything listed under Gaps |
| 4. Attack model | 5 threat-agent groups, 3 assets, 2 entry points | add agents with motivation and capability, and assets code cannot show (`add_threat_agent`, `add_asset`) |
| 5. Risk analysis | not performed by the tool: 11 MISSING, 0 WEAK, 3 UNVERIFIED rows in traceability-matrix.md; 0 assessed by the team | rate likelihood and impact, decide mitigations, record decisions with `assess` |

## Scope

Analyzed `orders-service-example` at depth 2 (L0 context, L1 components, L2 handlers and modules). Include globs: **. Exclude globs: none.

## Inputs (data gathering)

What the model was built from. The logical view comes from source code; the deployment view from descriptors; overrides record human decisions.

| Input | Files | Examples |
|---|---|---|
| Source code (logical view) | 6 | src/index.ts, src/infra/cache.ts, src/infra/db.ts, src/orders/routes.ts ... |
| Deployment descriptors (deployment view) | 2 | Dockerfile, docker-compose.yml |
| Dependency manifests | 1 | package.json |
| Overrides (human decisions) | 1 | .code2design/overrides.yaml |
| Source files read, nothing recognized | 2 | src/infra/auth.ts, src/infra/ratelimit.ts |

## Coverage

| Language | Files parsed |
|---|---|
| typescript | 8 |
| (test files, not modelled) | 0 |

Detectors: config@0.5, js@0.5, synth@0.10.0

Facts: app 1, boundary_hint 4, config_value 1, control 3, declared_link 2, dependencies 1, entry_point 2, listener 1, module 1, outbound_call 2, router 2, router_mount 1, schema 3, store_access 8

## Model

| Collection | Count |
|---|---|
| processes | 9 |
| entities | 2 |
| stores | 2 |
| boundaries | 4 |
| flows | 10 |
| entry_points | 2 |
| controls | 3 |
| weaknesses | 0 |
| schemas | 3 |
| assets | 3 |
| threat_agents | 5 |
| gaps | 5 |

## Attack surface

Entry points are where a threat agent first touches the system; exit points are where data leaves it; dependencies are code the team did not write.

- **http**: 2 entry points, 0 without a detected authentication control (0 of them published outside the deployment)
- **listeners**: src/index.ts port 8080
- **exit points carrying sensitive data**: Stripe Payments API
- **third-party dependencies**: 7 declared in package.json; those recognized as stores, SDKs or auth middleware appear in the model, the rest are unmodelled attack surface

### Third-party components

Code the team did not write. Roles come from the recognizers; packages with no role are not modelled. Vulnerability status is not looked up (use an SCA tool).

| Package | Declared version | Ecosystem | Manifest | Role in the model |
|---|---|---|---|---|
| express | ^4.19.0 | npm | package.json | - |
| express-rate-limit | ^7.4.0 | npm | package.json | - |
| ioredis | ^5.4.0 | npm | package.json | data store client (redis) |
| jsonwebtoken | ^9.0.2 | npm | package.json | - |
| pg | ^8.12.0 | npm | package.json | data store client (postgres) |
| stripe | ^16.0.0 | npm | package.json | external service client (Stripe API) |
| zod | ^3.23.0 | npm | package.json | - |

### Entry points

| Entry point | Exposure | Controls (registration order) | Reaches |
|---|---|---|---|
| GET /orders/{id} | public | requireJwt, rateLimit | Postgres: orders, Redis: order:* |
| POST /orders | public | requireJwt, rateLimit, CreateOrderRequest.parse | Stripe Payments API, Postgres: orders, Redis: order:* |

### Weaknesses

None detected.

### External entities

| Entity | Kind | Host |
|---|---|---|
| HTTP client | system | - |
| Stripe Payments API | system | api.stripe.com |

### Data stores

| Store | Technology | Data classes | Encryption at rest | Boundary |
|---|---|---|---|---|
| Postgres: orders | postgres | financial, pii | yes | container: db |
| Redis: order:* | redis | financial, pii | unknown | container: cache |

## Diagrams

diagrams/dfd-l0.mmd, dfd-l1.mmd and threat-model.mmd; 2 L2 views (dfd-l2-*.mmd); 2 of 2 entry points have a sequence diagram (flow-*.mmd), chosen public and unauthenticated first, then by the stores and services they reach. Each DFD keeps at most 25 nodes and 40 edges: lower-weight elements are collapsed into nodes marked (+N) and omitted flows are counted in a note on the diagram; model.ir.json has everything.

## Lint

- **warning** `asset-without-control` Authenticated HTTP caller reaches Secret STRIPE_SECRET_KEY with no control that stops it (row trace:ljxscrp5bt)
- **warning** `asset-without-control` Compromised external service reaches Secret STRIPE_SECRET_KEY with no control that stops it (row trace:a43nsdytqb)
- **warning** `asset-without-control` Rogue merchant operator reaches Secret STRIPE_SECRET_KEY with no control that stops it (row trace:6jrxcjr3gd)
- **warning** `asset-without-control` Authenticated HTTP caller reaches Personal data (PII) with no control that stops it (row trace:tmmg2jtr3b)
- **warning** `asset-without-control` Compromised external service reaches Personal data (PII) with no control that stops it (row trace:4f7aofhhmu)
- **warning** `asset-without-control` Insider with access to container: api reaches Personal data (PII) with no control that stops it (row trace:6la2bih3li)
- **warning** `asset-without-control` Rogue merchant operator reaches Personal data (PII) with no control that stops it (row trace:cthddrc5xr)
- **warning** `asset-without-control` Authenticated HTTP caller reaches Financial data with no control that stops it (row trace:4cuhiwckps)
- **warning** `asset-without-control` Compromised external service reaches Financial data with no control that stops it (row trace:coswnf3key)
- **warning** `asset-without-control` Insider with access to container: api reaches Financial data with no control that stops it (row trace:7ujt5txs5c)
- **warning** `asset-without-control` Rogue merchant operator reaches Financial data with no control that stops it (row trace:w6n6y7fr22)
- **info** `unknown-link-attributes` service -> Redis: order:*: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Postgres: orders -> service: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` service -> Postgres: orders: authentication=unknown, encryption=unknown
- **info** `unknown-link-attributes` Redis: order:* -> service: authentication=unknown, encryption=unknown

## Inferred elements (dashed in diagrams)

- Internet (confidence 0.8): 2 entry points are published outside the deployment (compose ports, LoadBalancer, NodePort or Ingress); their callers are placed in the Internet zone
- Compromised external service (confidence 0.7): each of the 1 outbound dependencies is a potentially hostile responder
- Anonymous HTTP caller (confidence 0.9): 2 entry points are reachable from outside, 0 of them without a detected authentication control
- Insider with access to container: api (confidence 0.8): one insider agent per trust boundary, placed inside it; it reaches 2 data store(s), holds 1 secret(s) and processes 2 data asset(s)
- Authenticated HTTP caller (confidence 0.9): 2 entry points require authentication; a holder of valid credentials is a distinct agent

## Gaps and questions

- `unknown_attribute` src/index.ts: Question: is TLS terminated in front of the HTTP listener of api? Inbound flows are marked encryption=unknown until answered.
- `unknown_attribute` src/orders/service.ts:17: Question: what is the authentication and encryption of the link to Redis: order:*?
- `unknown_attribute` src/orders/service.ts:24: Question: what is the authentication and encryption of the link to Postgres: orders?
- `unknown_attribute` src/orders/service.ts:17: Question: is Redis: order:* encrypted at rest? It holds financial, pii.
- `override_target_missing` .code2design/overrides.yaml:4: set_attribute override targets 'service -> Postgres: orders' which does not exist in the model
